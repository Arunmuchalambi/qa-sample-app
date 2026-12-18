import { expect, test } from '@playwright/test';
import { SignInPage } from '../pages/SignInPage';
import { fetchScan } from '../support/api';
import { KEYS } from '../support/data';
import { holdResponses } from '../support/network';

function scanIdFromUrl(url: string): string {
  const match = /\/scans\/([^/?#]+)/.exec(url);
  if (!match) {
    throw new Error(`not a scan detail url: ${url}`);
  }
  return match[1];
}

test.describe('scan list', () => {
  test('a started scan goes from RUNNING to COMPLETED without a page reload', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await page.evaluate(() => {
      (window as unknown as { __noReload: boolean }).__noReload = true;
    });
    await scans.startScan();
    await expect(scans.rows.first().locator('.badge-running')).toBeVisible();
    await expect(scans.rows.first().locator('.badge-completed')).toBeVisible({ timeout: 20_000 });
    expect(await page.evaluate(() => (window as unknown as { __noReload?: boolean }).__noReload)).toBe(true);
  });

  test('viewer cannot start a scan', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeViewer);
    await expect(scans.newScanButton).toBeDisabled();
  });

  test.fail('BUG-05: viewer cannot delete a scan from the dashboard', async ({ page }) => {
    const signIn = new SignInPage(page);
    const adminScans = await signIn.signInWithApiKey(KEYS.acmeAdmin);
    await adminScans.ensureCompletedScan();
    await adminScans.signOut();
    const scans = await signIn.signInWithApiKey(KEYS.acmeViewer);
    await expect(scans.completedRows.first()).toBeVisible();
    await expect(scans.deleteButton(scans.completedRows.first())).toBeDisabled();
  });

  test('confirming Delete removes the scan from the list', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await scans.startScan();
    await expect(scans.completedRows.first()).toBeVisible({ timeout: 20_000 });
    const scanId = await scans.firstCompletedScanId();
    await scans.openDeleteDialog(scans.rowById(scanId));
    await page.getByRole('button', { name: 'Delete', exact: true }).click();
    await expect(scans.deleteDialogHeading).toHaveCount(0);
    await expect(scans.rowById(scanId)).toHaveCount(0);
  });

  test.fail('BUG-12: Cancel in the delete dialog does not delete the scan', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const scanId = await scans.firstCompletedScanId();
    await scans.openDeleteDialog(scans.rowById(scanId));
    const listReload = page.waitForResponse(
      (response) => response.url().includes('/api/scans?') && response.request().method() === 'GET',
    );
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(scans.deleteDialogHeading).toHaveCount(0);
    await listReload;
    await expect(scans.rowById(scanId)).toHaveCount(1);
  });

  test('Escape in the delete dialog does not delete the scan', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const scanId = await scans.firstCompletedScanId();
    await scans.openDeleteDialog(scans.rowById(scanId));
    await page.keyboard.press('Escape');
    await expect(scans.deleteDialogHeading).toHaveCount(0);
    await expect(scans.rowById(scanId)).toHaveCount(1);
  });

  test.fail('BUG-13: signing out clears the previous tenant scans before another org signs in', async ({ page }) => {
    const signIn = new SignInPage(page);
    const acmeScans = await signIn.signInWithApiKey(KEYS.acmeAdmin);
    const acmeScanId = await acmeScans.firstCompletedScanId();
    await acmeScans.signOut();

    // Stay in the SPA (a reload would clear the in-memory cache) and keep Globex's list in flight.
    const gate = await holdResponses(page, '**/api/scans?**');
    await signIn.submitApiKey(KEYS.globexAdmin);
    await expect(page.getByText('Org Globex')).toBeVisible();
    // One non-retrying read: a retrying assertion would pass once Globex's own list replaces the leak.
    const leaked = await page.locator(`[data-scan-id="${acmeScanId}"]`).count();
    gate.release();
    expect(leaked).toBe(0);
  });
});

test.describe('scan detail', () => {
  test('summary cards and per-account scores match the API', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const detail = await scans.openCompletedScan();
    const scan = await fetchScan(page, KEYS.acmeAdmin, scanIdFromUrl(page.url()));
    await expect(detail.score).toHaveText(scan.score === null ? 'N/A' : scan.score.toFixed(1));
    await expect(detail.count('PASS')).toHaveText(String(scan.counts.PASS));
    await expect(detail.count('FAIL')).toHaveText(String(scan.counts.FAIL));
    await expect(detail.count('CANNOT_SCAN')).toHaveText(String(scan.counts.CANNOT_SCAN));
    for (const [accountId, score] of Object.entries(scan.account_scores)) {
      const row = page.locator(`[data-account-id="${accountId}"]`);
      await expect(row.getByTestId('account-score')).toHaveText(score === null ? 'N/A' : score.toFixed(1));
    }
  });

  test('status and severity filters narrow the table and are kept in the URL', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const detail = await scans.openCompletedScan();

    await detail.filterByStatus('FAIL');
    await expect(page).toHaveURL(/status=FAIL/);
    await expect(detail.findingRows.first()).toBeVisible();
    await expect(detail.findingRows.locator('.badge-pass')).toHaveCount(0);
    await expect(detail.findingRows.locator('.badge-cannot_scan')).toHaveCount(0);

    await detail.filterBySeverity('CRITICAL');
    await expect(page).toHaveURL(/severity=CRITICAL/);
    await expect(detail.findingRows.filter({ hasNotText: 'CRITICAL' })).toHaveCount(0);

    await detail.filterByStatus('');
    await detail.filterBySeverity('');
    await expect(page).not.toHaveURL(/status=|severity=/);
  });

  test.fail('BUG-06: range text shows the filtered total, not the unfiltered one', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const detail = await scans.openCompletedScan();
    const scan = await fetchScan(page, KEYS.acmeAdmin, scanIdFromUrl(page.url()));
    await detail.filterByStatus('FAIL');
    await expect(page).toHaveURL(/status=FAIL/);
    await expect(detail.range).toContainText(`of ${scan.counts.FAIL}`);
  });

  test('findings paginate forward and back', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const detail = await scans.openCompletedScan();
    const scan = await fetchScan(page, KEYS.acmeAdmin, scanIdFromUrl(page.url()));
    const total = scan.counts.PASS + scan.counts.FAIL + scan.counts.CANNOT_SCAN;
    test.skip(total <= 25, 'needs more findings than one page');

    const firstOnPage1 = await detail.findingRows.first().getAttribute('data-finding-id');
    await detail.nextButton.click();
    await expect(page).toHaveURL(/page=2/);
    await expect(detail.findingRows.first()).not.toHaveAttribute('data-finding-id', firstOnPage1 ?? '');
    await detail.previousButton.click();
    await expect(page).not.toHaveURL(/page=2/);
    await expect(detail.findingRows.first()).toHaveAttribute('data-finding-id', firstOnPage1 ?? '');
  });

  test('CSV export downloads every finding that matches the filter, not just one page', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.globexAdmin);
    const detail = await scans.openCompletedScan();
    const scan = await fetchScan(page, KEYS.globexAdmin, scanIdFromUrl(page.url()));
    await detail.filterByStatus('FAIL');
    await expect(page).toHaveURL(/status=FAIL/);
    const downloadPromise = page.waitForEvent('download');
    await detail.exportButton.click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/findings\.csv$/);
    const { readFile } = await import('node:fs/promises');
    const body = await readFile(await download.path(), 'utf-8');
    const lines = body.trim().split(/\r?\n/);
    expect(lines.length - 1).toBe(scan.counts.FAIL);
  });
});
