import { expect, type Locator, type Page } from '@playwright/test';

export class ScanDetailPage {
  readonly title: Locator;
  readonly score: Locator;
  readonly findingsTable: Locator;
  readonly findingRows: Locator;
  readonly statusFilter: Locator;
  readonly severityFilter: Locator;
  readonly providerFilter: Locator;
  readonly range: Locator;
  readonly nextButton: Locator;
  readonly previousButton: Locator;
  readonly exportButton: Locator;
  readonly dialog: Locator;
  readonly alert: Locator;

  constructor(readonly page: Page) {
    this.title = page.getByRole('heading', { name: /Scan started/ });
    this.score = page.getByTestId('scan-score');
    this.findingsTable = page.getByRole('table', { name: 'Findings' });
    this.findingRows = page.getByTestId('finding-row');
    this.statusFilter = page.getByTestId('filter-status');
    this.severityFilter = page.getByTestId('filter-severity');
    this.providerFilter = page.getByTestId('filter-provider');
    this.range = page.getByTestId('range-text');
    this.nextButton = page.getByRole('button', { name: 'Next' });
    this.previousButton = page.getByRole('button', { name: 'Previous' });
    this.exportButton = page.getByRole('button', { name: 'Export CSV' });
    this.dialog = page.getByRole('dialog');
    this.alert = page.getByRole('alert');
  }

  async expectLoaded() {
    await expect(this.title).toBeVisible();
    await expect(this.score).toBeVisible({ timeout: 20_000 });
    await expect(this.findingRows.first()).toBeVisible();
  }

  count(status: 'PASS' | 'FAIL' | 'CANNOT_SCAN'): Locator {
    return this.page.getByTestId(`count-${status}`);
  }

  async filterByStatus(status: string) {
    await this.statusFilter.selectOption(status);
  }

  async filterBySeverity(severity: string) {
    await this.severityFilter.selectOption(severity);
  }

  viewButton(name: RegExp): Locator {
    return this.page.getByRole('button', { name });
  }

  async openFinding(name: RegExp = /View details/) {
    await this.viewButton(name).first().click();
    await expect(this.dialog).toBeVisible();
  }

  async closeFindingWithEscape() {
    await this.page.keyboard.press('Escape');
    await expect(this.dialog).toHaveCount(0);
  }
}
