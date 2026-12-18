import type { Page } from '@playwright/test';

export interface Gate {
  release: () => void;
}

// Holds matching API responses until the test calls release(). Used instead of timed sleeps
// to look at loading states and to keep a response in flight on purpose.
export async function holdResponses(page: Page, urlGlob: string): Promise<Gate> {
  let release!: () => void;
  const opened = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(urlGlob, async (route) => {
    await opened;
    await route.continue();
  });
  return { release };
}

export async function fulfillJson(page: Page, urlGlob: string, status: number, body: unknown) {
  await page.route(urlGlob, (route) =>
    route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) }),
  );
}
