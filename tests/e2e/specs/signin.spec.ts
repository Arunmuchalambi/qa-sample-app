import { expect, test } from '@playwright/test';
import { signInWithApiKey, signOut } from '../helpers';

test('API key sign-in lands on scans and sign-out returns to sign-in', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await expect(page.getByText('Org Acme')).toBeVisible();
  await expect(page.getByText('Role:')).toContainText('admin');
  await signOut(page);
  await expect(page.getByLabel('API key')).toBeVisible();
});

test('invalid API key shows an alert', async ({ page }) => {
  await page.goto('/signin');
  await page.getByLabel('API key').fill('bad-key');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('alert')).toHaveText('Invalid API key');
});

test('password plus MFA signs in a viewer', async ({ page }) => {
  await page.goto('/signin');
  await page.getByRole('tab', { name: 'Email & MFA' }).click();
  await page.getByLabel('Email').fill('bob@acme.example');
  await page.getByLabel('Password').fill('AcmeViewer!2026');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByLabel('MFA code')).toBeVisible();
  // The live TOTP is generated in Node so the browser stays on the real MFA screen.
  const { createHmac } = await import('node:crypto');
  const secret = 'JBSWY3DPEHPK3PXQ';
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of secret) {
    bits += alphabet.indexOf(char).toString(2).padStart(5, '0');
  }
  const bytes = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const step = Math.floor(Date.now() / 1000 / 30);
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(step / 0x100000000), 0);
  msg.writeUInt32BE(step & 0xffffffff, 4);
  const digest = createHmac('sha1', bytes).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const codeInt = digest.readUInt32BE(offset) & 0x7fffffff;
  const code = String(codeInt % 1_000_000).padStart(6, '0');
  await page.getByLabel('MFA code').fill(code);
  await page.getByRole('button', { name: 'Verify & sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
  await expect(page.getByText('viewer')).toBeVisible();
});
