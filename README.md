# Mini Gauntlet — Staging Sample Application (`rc-2.4.0`)

This is the local System Under Test (SUT) for the QA Engineer Selection Assignment. It runs a Python FastAPI service with SQLite persistence and a React + TypeScript dashboard.

QA files added for this assignment: `TEST_PLAN.md`, `BUG_REPORTS.md`, `RELEASE_RECOMMENDATION.md`, `tests/`, and `.github/workflows/ci.yml`. `backend/`, `frontend/`, and `data/` are unchanged.

## What I did

I tested this build against the assignment spec. I did not change the application code. The steps below are the same order I followed.

1. Forked the sample app and read the spec, API, dashboard, and both inventory files.
2. Started the app and walked through sign-in, scans, findings, CSV export, and delete.
3. Compared each check result with the spec. Where the app disagreed with the spec, I recorded a bug.
4. Wrote table-driven scanner tests for all seven checks (PASS, FAIL, CANNOT_SCAN, port ranges, Deny/Egress/disabled rules, the 90-day key boundary, malformed records) and mocked AWS collection with moto.
5. Wrote API tests for login, MFA, roles, tenant isolation, uploads, findings, CSV, and SQLite.
6. Wrote Playwright tests with Page Objects for the dashboard: sign-in and MFA, live scan polling, filters, paging, CSV, delete dialogs, viewer limits, tenant switch, session handling, loading/empty/error/401 states, and axe on every page and dialog.
7. Left confirmed bugs asserted to the spec. Those tests are marked `xfail` or `test.fail`, so CI can stay green without hiding the defect.
8. Wrote the test plan, bug reports, and a No-Go release note.
9. Added GitHub Actions so lint, typecheck, and the full suite run on push.

After the first pass I re-read the brief line by line and filled the gaps I found (table-driven scanner tests, Page Objects, upload/CSV/paging/SQL cases, metrics and quarantine policy in the test plan). That pass found one more bug, BUG-15.

Release decision: **No-Go**. Details are in `BUG_REPORTS.md` and `RELEASE_RECOMMENDATION.md`.

## How to run the checks

Use Python 3.12. Python 3.9 cannot start this backend.

1. Clone this repository and open a terminal in the repo root.
2. Create a virtual environment and install the test tools:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
npm ci --prefix frontend
npm install --prefix tests/e2e
npx --prefix tests/e2e playwright install chromium
```

3. Start the app. Docker is the preferred way:

```bash
mkdir -p .qa-data/uploads
chmod -R 777 .qa-data
docker compose -f docker-compose.yml -f tests/ci/docker-compose.qa.yml up -d --build --wait
```

The extra compose file only mounts the SQLite file so SQL tests can read `DB_PATH`. It does not change application code.

If you cannot use Docker, start the backend and frontend with the commands in the sections below. Point `DB_PATH` at the same database file the backend is using.

4. Run the scanner tests. The API does not need to be running for this step:

```bash
pytest tests/scanner -q
```

5. Run the API and SQL tests:

```bash
API_BASE_URL=http://127.0.0.1:8000 DB_PATH=.qa-data/scans.db pytest tests/api -q
```

If you started the backend without Docker, use `DB_PATH=/tmp/mg_scans.db` instead.

6. Run the dashboard tests:

```bash
WEB_BASE_URL=http://127.0.0.1:3000 npm test --prefix tests/e2e
```

7. Run lint and type checks:

```bash
ruff check tests
npm run typecheck --prefix frontend
npx --prefix tests/e2e tsc --noEmit -p tests/e2e/tsconfig.json
npm run lint --prefix tests/e2e
```

Layout: `tests/scanner` (unit + moto), `tests/api` (HTTP + SQLite), `tests/e2e/specs` (Playwright specs), `tests/e2e/pages` (Page Objects), `tests/e2e/support` (API cross-check, route gate, TOTP).

Known flaky tests are tagged `quarantine` (pytest) or `@quarantine` (Playwright) and left out of the blocking CI steps. Nothing is quarantined today.

A known bug stays marked until it is fixed. If a marked test starts passing, remove the `xfail` or `test.fail` marker.

## Quick start (Docker)

Requirements: Docker Engine / Docker Desktop with Compose and free ports `3000` and `8000`.

```bash
docker compose up -d --build --wait
```

- Dashboard: `http://localhost:3000`
- REST API & OpenAPI Docs: `http://localhost:8000` (`http://localhost:8000/docs`)
- Stop: `docker compose down`
- Reset database and uploads: `docker compose down -v && docker compose up -d --build --wait`

If ports `3000` or `8000` are busy on your machine, override them:

```bash
MG_WEB_PORT=3001 MG_API_PORT=8001 docker compose up -d --build --wait
```

## Running locally without Docker

Backend:

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
MG_DATA_DIR=../data MG_DB_PATH=/tmp/mg_scans.db MG_UPLOAD_DIR=/tmp/mg_uploads uvicorn app.main:app --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

## Staging Organisations & Test Credentials

All accounts, keys, and TOTP secrets below are local staging test values only.

| Organisation | Role | API Key (`X-API-Key`) | Email & Password | TOTP Secret (Base32) | Snapshot File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Org Acme (`org_acme`) | `admin` | `acme-admin-key-01` | `alice@acme.example` / `AcmeAdmin!2026` | `JBSWY3DPEHPK3PXP` | `data/acme_inventory.json` |
| Org Acme (`org_acme`) | `viewer` | `acme-viewer-key-01` | `bob@acme.example` / `AcmeViewer!2026` | `JBSWY3DPEHPK3PXQ` | `data/acme_inventory.json` |
| Org Globex (`org_globex`) | `admin` | `globex-admin-key-01` | `carol@globex.example` / `GlobexAdmin!2026` | `JBSWY3DPEHPK3PXR` | `data/globex_inventory.json` |
| Org Globex (`org_globex`) | `viewer` | `globex-viewer-key-01` | `dan@globex.example` / `GlobexViewer!2026` | `JBSWY3DPEHPK3PXS` | `data/globex_inventory.json` |

## Snapshot & Collector Notes

- `data/acme_inventory.json` and `data/globex_inventory.json` are mounted read-only into the API container (`/app/data`). Do not modify the shipped snapshots when evaluating expected results.
- `backend/app/aws_collector.py` provides `collect_aws_account(...)`, an adapter that translates `boto3` S3, EC2, and IAM responses into the Mini Gauntlet snapshot schema so you can run mocked AWS tests with `moto`.

## Assumptions

- Assignment spec beats current behaviour. A green check in the UI is not evidence if the spec says FAIL.
- Score uses only PASS and FAIL. CANNOT_SCAN is out of the denominator.
- Cross-tenant access must 404, not 403, per the brief.
- Inventory fields are untrusted input, including finding descriptions.
- moto is enough for collector tests; no AWS account is required.

## Time spent

About 10 hours: 1.5h reading the spec and running the RC, 3.5h on scanner/API/SQL tests, 3h on Playwright, 1h on bug reports, the release note, CI, and a second pass against the brief.

## AI usage

Cursor was used for repo search and first drafts of tests and markdown. Assertions were checked against the assignment spec and against live responses from this RC.

## CI

GitHub Actions workflow: `.github/workflows/ci.yml`. Green run:

https://github.com/Arunmuchalambi/qa-sample-app/actions/runs/50396388757
