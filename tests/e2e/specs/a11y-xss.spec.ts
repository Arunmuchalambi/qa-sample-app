import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { ensureCompletedScan, signInWithApiKey } from '../helpers';

async function seriousViolations(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  return results.violations.filter((v) => ['serious', 'critical'].includes(v.impact ?? ''));
}

test('sign-in page has no serious axe violations', async ({ page }) => {
  await page.goto('/signin');
  expect(await seriousViolations(page), 'sign-in axe').toEqual([]);
});

test('scans list has no serious axe violations', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  expect(await seriousViolations(page), 'scans axe').toEqual([]);
});

test.fail('scan detail and finding dialog have no serious axe violations', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  expect(await seriousViolations(page), 'scan detail axe').toEqual([]);
  await page.getByRole('button', { name: /View details/ }).first().click();
  await expect(page.getByRole('dialog')).toBeVisible();
  expect(await seriousViolations(page), 'finding dialog axe').toEqual([]);
});

test.fail('scans page exposes labelled filter controls after a scan exists', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  await expect(page.getByLabel('Status')).toBeVisible();
  await expect(page.getByLabel('Severity')).toBeVisible();
  await expect(page.getByLabel('Provider')).toBeVisible();
  await expect(page.getByLabel('Account')).toBeVisible();
});

test.fail('finding details render untrusted resource descriptions as text', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await page.getByRole('button', { name: 'New scan' }).click();
  await page.getByRole('button', { name: 'Start', exact: true }).click();
  await expect(page.locator('.badge-completed').first()).toBeVisible({ timeout: 20_000 });
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  await page.getByRole('button', { name: /View details of GCP-VPC-01 for fw-vendor-rdp/ }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog.locator('img')).toHaveCount(0);
  await expect(dialog.getByTestId('finding-resource_description')).toContainText('xss-probe');
});

test('keyboard can open and dismiss finding details', async ({ page }) => {
  await signInWithApiKey(page, 'globex-admin-key-01');
  await ensureCompletedScan(page);
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  await page.getByRole('button', { name: /View details/ }).first().focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
});
