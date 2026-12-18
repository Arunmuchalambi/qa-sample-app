import { expect, test } from '@playwright/test';
import { ScanDetailPage } from '../pages/ScanDetailPage';
import { ScansPage } from '../pages/ScansPage';
import { SignInPage } from '../pages/SignInPage';
import { KEYS } from '../support/data';
import { fulfillJson, holdResponses } from '../support/network';

const emptyList = { items: [], total: 0, page: 1, page_size: 20 };

function fakeScan(id: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    status: 'COMPLETED',
    started_at: '2026-11-01T10:00:00Z',
    finished_at: '2026-11-01T10:00:03Z',
    account_ids: ['445566778899'],
    score: 80,
    counts: { PASS: 8, FAIL: 2, CANNOT_SCAN: 0 },
    fail_by_severity: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0 },
    account_scores: { '445566778899': 80 },
    ...overrides,
  };
}

test.describe('scan list states', () => {
  test('shows a loading state while the list request is in flight', async ({ page }) => {
    const signIn = new SignInPage(page);
    await signIn.goto();
    const gate = await holdResponses(page, '**/api/scans?**');
    await signIn.submitApiKey(KEYS.acmeAdmin);
    const scans = new ScansPage(page);
    await expect(scans.loadingText).toBeVisible();
    gate.release();
    await expect(scans.loadingText).toHaveCount(0);
  });

  test('shows an empty state when the org has no scans', async ({ page }) => {
    await fulfillJson(page, '**/api/scans?**', 200, emptyList);
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.globexViewer);
    await expect(scans.emptyText).toBeVisible();
    await expect(scans.rows).toHaveCount(0);
  });

  test('shows an alert with Retry when the list fails, and recovers after Retry', async ({ page }) => {
    let failing = true;
    await page.route('**/api/scans?**', async (route) => {
      if (failing) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ detail: 'scan store unavailable' }),
        });
      } else {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ items: [fakeScan('s-1')], total: 1, page: 1, page_size: 20 }),
        });
      }
    });
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await expect(scans.alert).toContainText('scan store unavailable');
    failing = false;
    await scans.retryButton.click();
    await expect(scans.alert).toHaveCount(0);
    await expect(scans.rows).toHaveCount(1);
  });

  test('shows N/A for a scan without a score and the page range for long lists', async ({ page }) => {
    const items = Array.from({ length: 20 }, (_, i) =>
      fakeScan(`s-${i}`, { score: i === 0 ? null : 75.5, counts: { PASS: 0, FAIL: 0, CANNOT_SCAN: 3 } }),
    );
    await fulfillJson(page, '**/api/scans?**', 200, { items, total: 45, page: 1, page_size: 20 });
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeViewer);
    await expect(scans.rows).toHaveCount(20);
    await expect(scans.rows.first()).toContainText('N/A');
    await expect(scans.rows.nth(1)).toContainText('75.5');
    await expect(scans.range).toHaveText('Showing 1–20 of 45');
    await expect(scans.nextButton).toBeEnabled();
  });
});

test.describe('scan detail states', () => {
  test('an unknown scan id shows the not-found state', async ({ page }) => {
    await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await page.goto('/scans/does-not-exist');
    await expect(page.getByRole('heading', { name: 'Scan not found' })).toBeVisible();
  });

  test('a scan that is still running shows a status message instead of results', async ({ page }) => {
    await fulfillJson(page, '**/api/scans/s-run', 200, fakeScan('s-run', { status: 'RUNNING', finished_at: null, score: null }));
    await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await page.goto('/scans/s-run');
    await expect(page.getByRole('status')).toContainText('Scanning accounts');
    await expect(new ScanDetailPage(page).score).toHaveCount(0);
  });

  test('a failed scan shows an alert', async ({ page }) => {
    await fulfillJson(page, '**/api/scans/s-bad', 200, fakeScan('s-bad', { status: 'FAILED', score: null }));
    await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await page.goto('/scans/s-bad');
    await expect(page.getByRole('alert')).toContainText('This scan failed before completing');
  });

  test('findings show loading, then an error with Retry, then the empty-filter message', async ({ page }) => {
    await fulfillJson(page, '**/api/scans/s-ok', 200, fakeScan('s-ok'));
    await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);

    const gate = await holdResponses(page, '**/api/scans/s-ok/findings?**');
    await page.goto('/scans/s-ok');
    await expect(page.getByText('Loading findings…')).toBeVisible();
    await page.unroute('**/api/scans/s-ok/findings?**');
    gate.release();

    await fulfillJson(page, '**/api/scans/s-ok/findings?**', 500, { detail: 'findings unavailable' });
    await page.reload();
    const detail = new ScanDetailPage(page);
    await expect(detail.alert).toContainText('findings unavailable');

    await page.unroute('**/api/scans/s-ok/findings?**');
    await fulfillJson(page, '**/api/scans/s-ok/findings?**', 200, { items: [], total: 0, page: 1, page_size: 25 });
    await page.getByRole('button', { name: 'Retry' }).click();
    await expect(page.getByText('No findings match these filters.')).toBeVisible();
  });
});
