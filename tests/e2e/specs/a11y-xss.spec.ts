import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { SignInPage } from '../pages/SignInPage';
import { KEYS } from '../support/data';

async function seriousViolations(page: Page, disabledRules: string[] = []) {
  const results = await new AxeBuilder({ page }).disableRules(disabledRules).analyze();
  return results.violations.filter((v) => ['serious', 'critical'].includes(v.impact ?? ''));
}

test.describe('accessibility (axe, serious and critical)', () => {
  test('sign-in page', async ({ page }) => {
    await new SignInPage(page).goto();
    expect(await seriousViolations(page), 'api key tab').toEqual([]);
    await new SignInPage(page).openPasswordTab();
    expect(await seriousViolations(page), 'email & MFA tab').toEqual([]);
  });

  test('scans list and its dialogs', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await scans.ensureCompletedScan();
    expect(await seriousViolations(page), 'scans list').toEqual([]);

    await scans.newScanButton.click();
    await expect(page.getByRole('heading', { name: 'New scan' })).toBeVisible();
    expect(await seriousViolations(page), 'new scan dialog').toEqual([]);
    await page.keyboard.press('Escape');

    await scans.openDeleteDialog(scans.completedRows.first());
    expect(await seriousViolations(page), 'delete dialog').toEqual([]);
    await page.keyboard.press('Escape');
  });

  test('scan detail (everything except the unlabelled filters) and the finding dialog', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const detail = await scans.openCompletedScan();
    expect(await seriousViolations(page, ['select-name']), 'scan detail').toEqual([]);
    await detail.openFinding();
    expect(await seriousViolations(page), 'finding dialog').toEqual([]);
  });

  test.fail('BUG-14: scan detail filters have accessible names', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await scans.openCompletedScan();
    const selectNameViolations = (await seriousViolations(page)).filter((v) => v.id === 'select-name');
    expect(selectNameViolations).toEqual([]);
  });

  test.fail('BUG-14: filter controls can be found by their label', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await scans.openCompletedScan();
    for (const label of ['Status', 'Severity', 'Provider', 'Account']) {
      await expect(page.getByLabel(label, { exact: true })).toBeVisible();
    }
  });
});

test.describe('untrusted content', () => {
  test.fail('BUG-11: a resource description is rendered as text, not HTML', async ({ page }) => {
    let dialogOpened = false;
    page.on('dialog', async (dialog) => {
      dialogOpened = true;
      await dialog.dismiss();
    });
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    const detail = await scans.openCompletedScan();
    await detail.openFinding(/View details of GCP-VPC-01 for fw-vendor-rdp/);
    await expect(detail.dialog.locator('img')).toHaveCount(0);
    await expect(detail.dialog.getByTestId('finding-resource_description')).toContainText('xss-probe');
    expect(dialogOpened).toBe(false);
  });
});

test.describe('keyboard', () => {
  test('a finding opens with Enter and closes with Escape, returning focus to the trigger', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.globexAdmin);
    const detail = await scans.openCompletedScan();
    const trigger = detail.viewButton(/View details/).first();
    await trigger.focus();
    await page.keyboard.press('Enter');
    await expect(detail.dialog).toBeVisible();
    await detail.closeFindingWithEscape();
    await expect(trigger).toBeFocused();
  });
});
