import { expect, type Locator, type Page } from '@playwright/test';
import { ScansPage } from './ScansPage';

export class SignInPage {
  readonly heading: Locator;
  readonly apiKeyInput: Locator;
  readonly emailInput: Locator;
  readonly passwordInput: Locator;
  readonly mfaInput: Locator;
  readonly alert: Locator;
  readonly notice: Locator;

  constructor(readonly page: Page) {
    this.heading = page.getByRole('heading', { name: 'Sign in' });
    this.apiKeyInput = page.getByLabel('API key');
    this.emailInput = page.getByLabel('Email');
    this.passwordInput = page.getByLabel('Password');
    this.mfaInput = page.getByLabel('MFA code');
    this.alert = page.getByRole('alert');
    this.notice = page.getByRole('status');
  }

  async goto() {
    await this.page.goto('/signin');
    await expect(this.heading).toBeVisible();
  }

  async submitApiKey(key: string) {
    await this.apiKeyInput.fill(key);
    await this.page.getByRole('button', { name: 'Sign in' }).click();
  }

  async signInWithApiKey(key: string): Promise<ScansPage> {
    await this.goto();
    await this.submitApiKey(key);
    const scans = new ScansPage(this.page);
    await scans.expectLoaded();
    return scans;
  }

  async openPasswordTab() {
    await this.page.getByRole('tab', { name: 'Email & MFA' }).click();
  }

  async submitPassword(email: string, password: string) {
    await this.emailInput.fill(email);
    await this.passwordInput.fill(password);
    await this.page.getByRole('button', { name: 'Continue' }).click();
  }

  async submitMfa(code: string) {
    await this.mfaInput.fill(code);
    await this.page.getByRole('button', { name: 'Verify & sign in' }).click();
  }
}
