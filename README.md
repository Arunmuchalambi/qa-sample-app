# Mini Gauntlet — Staging Sample Application (`rc-2.4.0`)

This is the local System Under Test (SUT) for the QA Engineer Selection Assignment. It runs a Python FastAPI service with SQLite persistence and a React + TypeScript dashboard.

QA deliverables live beside the SUT: `TEST_PLAN.md`, `BUG_REPORTS.md`, `RELEASE_RECOMMENDATION.md`, `tests/`, and `.github/workflows/ci.yml`. The application code under `backend/`, `frontend/`, and `data/` was not modified.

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

## QA suite setup

Python 3.12 is the version CI uses. The backend image is 3.12 as well; 3.9 cannot import `str | None` annotations in this tree.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
npm ci --prefix frontend
npm install --prefix tests/e2e
npx --prefix tests/e2e playwright install chromium
```

Start the SUT (Docker, preferred):

```bash
mkdir -p .qa-data && chmod 777 .qa-data
docker compose -f docker-compose.yml -f tests/ci/docker-compose.qa.yml up -d --build --wait
```

The extra compose file only bind-mounts SQLite so SQL tests can open `DB_PATH`. It does not change SUT source.

Without Docker, start the backend and frontend as in the sections above, and point `DB_PATH` at the same file you passed as `MG_DB_PATH`.

## How to run each suite

```bash
# scanner + moto + jsonschema (no running API required)
pytest tests/scanner -q

# API, RBAC, uploads, findings, SQLite
API_BASE_URL=http://127.0.0.1:8000 DB_PATH=/tmp/mg_scans.db pytest tests/api -q
# If the API is the Docker stack, use DB_PATH=.qa-data/scans.db instead.

# dashboard + axe
WEB_BASE_URL=http://127.0.0.1:3000 npm test --prefix tests/e2e

# lint / types
ruff check tests
npm run typecheck --prefix frontend
npx --prefix tests/e2e tsc --noEmit -p tests/e2e/tsconfig.json
npm run lint --prefix tests/e2e
```

Confirmed defects stay asserted against the spec and are marked `pytest.mark.xfail(strict=True, reason="BUG-XX: ...")` or Playwright `test.fail()`. If a bug is fixed, those markers fail the build until they are removed.

## Assumptions

- Assignment spec beats current behaviour. A green check in the UI is not evidence if the spec says FAIL.
- Score uses only PASS and FAIL. CANNOT_SCAN is out of the denominator.
- Cross-tenant access must 404, not 403, per the brief.
- Inventory fields are untrusted input, including finding descriptions.
- moto is enough for collector tests; no AWS account is required.

## Time spent

About 7 hours: 1.5h on the spec and a live walk of rc-2.4.0, 2.5h on scanner/API/SQL tests, 2h on Playwright (including a false-green cache test that was reloading the SPA), 1h on bug write-ups, the release note, and CI. Stretch goals were left out.

## AI usage

Cursor was used to speed up repo navigation, draft test boilerplate, and tighten markdown. Every assertion was checked against the assignment spec and against live API/UI responses from this RC. I can walk through and edit any test in the follow-up interview.

## CI

GitHub Actions workflow: `.github/workflows/ci.yml`. After the first successful run on this fork, the green run is:

https://github.com/Arunvmuchalambi/qa-sample-app/actions
