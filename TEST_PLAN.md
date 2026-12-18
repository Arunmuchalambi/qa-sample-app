# Mini Gauntlet test plan

SUT: `qa-sample-app` rc-2.4.0. Results are judged against the assignment spec. `backend/`, `frontend/` and `data/` are unchanged.

## Risk matrix

Score = likelihood × impact (H=3, M=2, L=1). Score 6+ is tested first and blocks a release.

| Area | L | I | Score | Covered by |
| --- | --- | --- | --- | --- |
| Check results and scoring | H | H | 9 | scanner tables, both inventories |
| Tenant isolation, RBAC, XSS | M | H | 6 | API RBAC/uploads, E2E tenant switch and dialogs |
| Auth, MFA, rate limit | M | H | 6 | `test_auth.py`, sign-in E2E |
| Bad records / AccessDenied | H | M | 6 | scanner, moto, uploaded snapshots |
| Uploads, SQLite, filters, CSV | H/M | M | 4–6 | API, SQL, E2E filters/CSV |
| UI states and accessibility | M | M/L | 2–4 | `ui-states.spec.ts`, axe |

## Pyramid

| Layer | Tests | Owns |
| --- | --- | --- |
| Scanner unit + moto | 212 | Check logic, boundaries, collector |
| API + SQL | 117 | Contracts, auth, tenancy, data integrity |
| Playwright + axe | 37 | Journeys, dialogs, cache, a11y, UI vs API |

A rule that can be checked without a browser is not left to the browser. The UI suite asserts what a user sees and cross-checks numbers with the API.

## Data and isolation

Shipped inventories stay read-only. Extra cases go through signed uploads. moto uses no real credentials. Each test starts its own scan and asserts by id, so suites can rerun on a long-lived database. Playwright uses one worker because tenants share one SQLite file.

## Flake and quarantine policy

No `waitForTimeout`. Scans are polled. Loading states are held with a route gate and released by the test. Playwright retries once in CI; a pass on retry counts as flaky. pytest does not retry.

A test that flakes twice in 14 days is quarantined the same day: pytest marker `quarantine`, or Playwright tag `@quarantine`. CI leaves those out of the blocking steps (`-m "not quarantine"`, `--grep-invert @quarantine`) and lists them. Nothing is quarantined in this submission. Each quarantined test needs an owner and a ticket, and is fixed or deleted within 14 days. A P0 journey in quarantine needs a manual check before release. Do not hide flake with sleeps, weaker asserts, or extra retries. A confirmed product bug is not flake: it stays in the blocking job as `xfail(strict=True)` or `test.fail()` and is listed in `BUG_REPORTS.md`.

## Quality metrics

| Metric | Definition | Target | This cycle |
| --- | --- | --- | --- |
| Escaped defects | Defects found after release ÷ all defects for that release | 0 P0/P1 | 15 found before release, 0 known escapes |
| Flaky-test rate | Tests that retried or were quarantined ÷ executions, 14 days | under 1% | 0 retries on the final local E2E run |
| Critical-journey coverage | Journeys with an automated test ÷ listed journeys | 100% | 8 of 8 |

Journeys: API-key sign-in and scan to COMPLETED; password + MFA; viewer cannot start or delete; filter, page and CSV; delete confirm/Cancel/Escape; other org cannot read; tenant switch after sign-out; signed upload then scan.

## PR gate and release gate

PR gate, blocking: ruff, eslint, `tsc --noEmit`, scanner, API/SQL, full Playwright. Green except documented strict xfails. An unexpected pass of an xfail also fails the PR.

Release gate: PR gate green on the release commit; no P0/P1 open; no P0 journey in quarantine; rerun on the Docker build; review escaped defects and flaky rate; manual layout check and a keyboard pass of sign-in, viewer limits and delete.

rc-2.4.0 fails the release gate (BUG-01, 04, 05, 11, 12, 13). See `RELEASE_RECOMMENDATION.md`.

Not automated: visual regression, load, live cloud collectors.
