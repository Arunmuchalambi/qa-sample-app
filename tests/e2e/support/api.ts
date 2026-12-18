import type { Page } from '@playwright/test';

export interface ScanSummary {
  id: string;
  status: string;
  score: number | null;
  counts: { PASS: number; FAIL: number; CANNOT_SCAN: number };
  account_scores: Record<string, number | null>;
}

// Reads the same data the UI renders, straight from the API, so UI numbers can be cross-checked.
export async function fetchScan(page: Page, apiKey: string, scanId: string): Promise<ScanSummary> {
  const response = await page.request.get(`/api/scans/${scanId}`, {
    headers: { 'X-API-Key': apiKey },
  });
  if (!response.ok()) {
    throw new Error(`GET /api/scans/${scanId} -> ${response.status()}`);
  }
  return (await response.json()) as ScanSummary;
}
