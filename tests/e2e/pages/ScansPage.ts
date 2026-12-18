import { expect, type Locator, type Page } from '@playwright/test';
import { ScanDetailPage } from './ScanDetailPage';
import { SignInPage } from './SignInPage';

export class ScansPage {
  readonly heading: Locator;
  readonly newScanButton: Locator;
  readonly rows: Locator;
  readonly completedRows: Locator;
  readonly loadingText: Locator;
  readonly emptyText: Locator;
  readonly alert: Locator;
  readonly retryButton: Locator;
  readonly range: Locator;
  readonly nextButton: Locator;
  readonly deleteDialogHeading: Locator;

  constructor(readonly page: Page) {
    this.heading = page.getByRole('heading', { name: 'Scans' });
    this.newScanButton = page.getByRole('button', { name: 'New scan' });
    this.rows = page.getByTestId('scan-row');
    this.completedRows = this.rows.filter({ has: page.locator('.badge-completed') });
    this.loadingText = page.getByText('Loading scans…');
    this.emptyText = page.getByText('No scans yet. Start one with New scan.');
    this.alert = page.getByRole('alert');
    this.retryButton = page.getByRole('button', { name: 'Retry' });
    this.range = page.getByTestId('scans-range');
    this.nextButton = page.getByRole('button', { name: 'Next' });
    this.deleteDialogHeading = page.getByRole('heading', { name: 'Delete scan?' });
  }

  async expectLoaded() {
    await expect(this.heading).toBeVisible();
  }

  rowById(scanId: string): Locator {
    return this.page.locator(`[data-scan-id="${scanId}"]`);
  }

  deleteButton(row: Locator): Locator {
    return row.getByRole('button', { name: /Delete scan started/ });
  }

  async startScan() {
    await this.newScanButton.click();
    await expect(this.page.getByRole('heading', { name: 'New scan' })).toBeVisible();
    await this.page.getByRole('button', { name: 'Start', exact: true }).click();
  }

  async ensureCompletedScan() {
    if ((await this.rows.count()) === 0) {
      await this.startScan();
    }
    await expect(this.completedRows.first()).toBeVisible({ timeout: 20_000 });
  }

  async firstCompletedScanId(): Promise<string> {
    await this.ensureCompletedScan();
    const id = await this.completedRows.first().getAttribute('data-scan-id');
    expect(id).toBeTruthy();
    return id as string;
  }

  async openCompletedScan(): Promise<ScanDetailPage> {
    await this.ensureCompletedScan();
    await this.completedRows.first().getByRole('link').click();
    const detail = new ScanDetailPage(this.page);
    await detail.expectLoaded();
    return detail;
  }

  async openDeleteDialog(row: Locator) {
    await this.deleteButton(row).click();
    await expect(this.deleteDialogHeading).toBeVisible();
  }

  async signOut(): Promise<SignInPage> {
    await this.page.getByRole('button', { name: 'Sign out' }).click();
    const signIn = new SignInPage(this.page);
    await expect(signIn.heading).toBeVisible();
    return signIn;
  }
}
