# Mini Gauntlet test plan

SUT: `qa-sample-app` rc-2.4.0, FastAPI + SQLite API and React dashboard. I treated the assignment spec as the oracle and left `backend/`, `frontend/`, and `data/` unchanged.

## Pages covering risk

| Area | Why it matters | Where it is tested |
| --- | --- | --- |
| Check catalog and scoring | A wrong PASS/FAIL changes the posture score used for go-live | `tests/scanner/` against spec rules and both shipped inventories |
| Snapshot resilience | One bad record or AccessDenied must not hide the rest of an account | scanner unit tests + uploaded snapshots in `tests/api/test_findings.py` |
| Auth, MFA, RBAC, tenancy | Viewer writes and cross-org reads are release blockers | `tests/api/test_auth.py`, `test_rbac.py` |
| Uploads | Path traversal and missing size limits are security defects | `tests/api/test_uploads.py` |
| Findings, CSV, SQLite | Filter totals, formula injection, cascade delete | `tests/api/test_findings.py`, `test_sql.py` |
| Dashboard journeys | Admins and viewers use scans, filters, CSV, dialogs | `tests/e2e/specs/` |
| Accessibility / XSS | Finding text comes from cloud inventory and must stay text | axe + dialog tests in `tests/e2e/specs/a11y-xss.spec.ts` |

## Pyramid

- Many scanner unit tests: cheap, import `app.checks` / `app.aws_collector` only, including moto.
- API tests over HTTP with `X-API-Key` and Bearer tokens. No backend imports.
- Fewer Playwright journeys for sign-in, scan, filter, export, delete, tenant switch.
- Direct SQLite reads for counts and delete integrity.

I did not try to automate every visual pixel. I did automate every spec rule that can silently ship a wrong score or leak another tenant’s findings.

## Data and isolation

Shipped snapshots stay read-only. Extra cases (malformed bucket, CSV `=CMD()`, empty collections) go through signed uploads so the SUT data files are not edited. moto builds a throwaway AWS account; no real cloud credentials.

Accounts used: Acme admin/viewer and Globex admin/viewer from the assignment sheet.

## Flake policy

Scans are asynchronous. Tests poll `GET /api/scans/{id}` until status leaves `RUNNING` (20s budget). Acme’s `simulated_latency_ms` is why a blind sleep is not used. Playwright retries once on CI. Confirmed product defects are marked `xfail(strict=True)` or `test.fail()` so a later silent fix is visible, and assertions stay on the spec.

## Critical journeys

1. Admin signs in, starts a full org scan, waits for COMPLETED, reads score and FAIL rows.
2. Viewer can read scans and cannot start one.
3. Filter FAIL + CRITICAL, export CSV, open finding details, Escape closes the dialog.
4. Globex must not read Acme scan JSON, findings, or CSV.
5. Sign out without reloading, sign in as the other org, previous tenant’s cached scan list must be gone.
6. List loading, empty, error/retry, and unknown-scan states via `page.route`.

## PR vs release gates

PR (must stay green except documented xfails):

- ruff, eslint, `tsc --noEmit`
- scanner + API + SQL pytest
- Playwright smoke: sign-in, viewer New scan disabled, one completed scan detail

Release (full nightly / pre-tag):

- moto collector
- upload negative cases
- MFA 429
- axe on sign-in
- XSS dialog and tenant-cache journeys
- cascade delete SQL check

A PR can merge with known xfails listed in `BUG_REPORTS.md`. A production release cannot: BUG-04 (CSV tenant leak), BUG-05 (viewer delete), BUG-11 (XSS), and BUG-01 (missed public SSH on IPv6) are no-go until fixed.

## What I would add with more time

Hypothesis against check functions, a k6 scan-start burst, and OpenAPI contract checks. Those were stretch goals and not required to judge this RC.
