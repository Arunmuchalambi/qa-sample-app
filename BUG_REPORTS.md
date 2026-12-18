# Mini Gauntlet defect reports

Build: rc-2.4.0. Environment: API on `:8000`, dashboard on `:3000`, shipped inventories dated `2026-11-01T00:00:00Z`.

Severity is the technical damage. Priority is the order I would fix them in (P0 = block release now, P1 = fix before any shared tenant, P2 = fix this release, P3 = backlog).

Every bug below is asserted to the spec in an automated test that is marked `xfail(strict=True)` (pytest) or `test.fail()` (Playwright). The test therefore stays green while the defect exists, and turns red the day somebody fixes it without removing the marker.

| ID | Title | Severity | Priority | Component |
| --- | --- | --- | --- | --- |
| BUG-01 | IPv6 `::/0` SSH rule reported PASS | Critical | P0 | `AWS-EC2-01` |
| BUG-04 | Findings CSV readable across tenants | Critical | P0 | API CSV export |
| BUG-11 | Resource description rendered as HTML | Critical | P0 | Finding dialog |
| BUG-03 | One malformed record hides the rest of the collection | High | P1 | Scanner engine |
| BUG-05 | Viewer can delete scans | High | P1 | API + dashboard |
| BUG-09 | Presign accepts unsafe filenames | High | P1 | Uploads |
| BUG-12 | Delete dialog Cancel deletes | High | P1 | Dashboard |
| BUG-13 | Sign-out keeps the previous tenant's scan list | High | P1 | Dashboard |
| BUG-02 | Key aged exactly 90 days is FAIL | Medium | P2 | `AWS-IAM-01` |
| BUG-06 | Findings `total` ignores filters | Medium | P2 | API + dashboard |
| BUG-07 | Deleting a scan leaves finding rows | Medium | P2 | SQLite |
| BUG-08 | Overlapping scan of a RUNNING account accepted | Medium | P2 | `POST /api/scans` |
| BUG-10 | Upload over 5 MiB accepted | Medium | P2 | Uploads |
| BUG-14 | Findings filters have no accessible name | Low | P3 | Dashboard |
| BUG-15 | Severity filter is case-sensitive, the others are not | Low | P3 | Findings API |

---

## BUG-01 — AWS security group open to IPv6 SSH is reported PASS

- Severity / priority: Critical / P0
- Component: `AWS-EC2-01`
- Spec: FAIL if ingress allows port 22 or 3389 over tcp/-1 from `0.0.0.0/0` or `::/0`.
- Repro:
  1. Sign in as Acme admin and scan account `445566778899`.
  2. Open the finding for `sg-acme-ssh-v6`.
- Expected: FAIL. The inventory rule is tcp/22 from `::/0` only.
- Actual: PASS, details `No ingress rule exposes SSH or RDP to the internet`.
- Evidence: `GET /api/scans/{id}/findings?check_id=AWS-EC2-01` shows `sg-acme-ssh-v6` as PASS; the same result comes from calling `check_aws_ec2_01` directly with `cidrs: ["::/0"]` for port 22, port 3389 and protocol `-1`.
- Root-cause hypothesis: `INTERNET_CIDRS` is only `("0.0.0.0/0",)`. The collector already copies `Ipv6Ranges` into `cidrs`, so the miss is in the check, not in collection. GCP's check has `::/0` in its own list, which supports this.
- Regression tests:
  - `tests/scanner/test_checks.py::test_ec2_ingress_matrix[ipv6-ssh]`, `[ipv6-rdp]`, `[ipv6-all-protocols]`
  - `tests/scanner/test_inventory.py::test_acme_ipv6_bastion_fails`

## BUG-02 — IAM key aged exactly 90 days is FAIL

- Severity / priority: Medium / P2
- Component: `AWS-IAM-01`
- Spec: FAIL only when the age is greater than 90 days. Exactly 90 days is PASS.
- Repro: scan Acme AWS prod and open `deploy-bot` (`created_at` `2026-08-03T00:00:00Z`, snapshot `2026-11-01T00:00:00Z`).
- Expected: PASS.
- Actual: FAIL, `Active access key AKIAEXAMPLE0001 is 90 days old`. A key one second under (89d 23:59:59) passes and one second over fails, so only the boundary is wrong.
- Root-cause hypothesis: `if age >= MAX_KEY_AGE`. The spec wants `>`.
- Regression tests:
  - `tests/scanner/test_checks.py::test_iam_key_age_boundary[exactly-90d]`
  - `tests/scanner/test_inventory.py::test_acme_deploy_bot_exactly_90_days_passes`

## BUG-03 — One malformed resource aborts the rest of the collection

- Severity / priority: High / P1
- Component: scanner `run_collection`
- Spec: one malformed record emits CANNOT_SCAN and the remaining resources are still scanned.
- Repro: upload three S3 buckets (good, `public_access_block: "nope"`, good) and scan the upload.
- Expected: PASS, CANNOT_SCAN, PASS.
- Actual: PASS for the first bucket, CANNOT_SCAN for the broken one, no finding at all for the third. Reproduced for all seven checks with the same record shape.
- Root-cause hypothesis: the `try` wraps the whole `for` loop, so the `except` branch appends one CANNOT_SCAN and leaves the loop.
- Why it matters: a dropped finding looks like a clean resource, and it also shifts the score.
- Regression tests:
  - `tests/scanner/test_checks.py::test_malformed_record_does_not_hide_later_resources` (7 parameters, one per check)
  - `tests/api/test_findings.py::test_uploaded_malformed_bucket_does_not_hide_later_resources`

## BUG-04 — Findings CSV is readable across tenants

- Severity / priority: Critical / P0
- Component: `GET /api/scans/{id}/findings.csv`
- Spec: cross-tenant scan, finding, CSV and delete access returns 404.
- Repro: create an Acme scan, then call its CSV URL with `X-API-Key: globex-admin-key-01`.
- Expected: 404.
- Actual: 200 and the full Acme CSV. JSON scan, findings and delete correctly return 404.
- Root-cause hypothesis: the CSV handler calls `db.get_scan_by_id` and ignores the principal's `org_id`, unlike the JSON handlers which call `db.get_scan(..., org_id)`.
- Regression test: `tests/api/test_rbac.py::test_cross_tenant_csv_is_404`

## BUG-05 — Viewer can delete scans

- Severity / priority: High / P1
- Component: `DELETE /api/scans/{id}`, scans list in the dashboard
- Spec: mutating routes, including DELETE, return 403 for a viewer.
- Repro: Acme admin creates a scan, Acme viewer calls DELETE on it.
- Expected: 403 and the scan is still there.
- Actual: 204, and a later GET returns 404. In the dashboard the Delete button is enabled for a viewer.
- Root-cause hypothesis: the delete route depends on `require_principal` instead of `require_admin`; the UI only disables New scan.
- Regression tests:
  - `tests/api/test_rbac.py::test_viewer_cannot_delete_scan`
  - `tests/e2e/specs/scans.spec.ts` › "BUG-05: viewer cannot delete a scan from the dashboard"

## BUG-06 — Findings `total` ignores filters

- Severity / priority: Medium / P2
- Component: `GET /api/scans/{id}/findings`, range text under the findings table
- Spec: `total` equals the number of matching rows.
- Repro: full Acme scan, then request `?status=FAIL`.
- Expected: `total` equals `counts.FAIL` (10 on the shipped snapshot).
- Actual: `total` stays 26 while `items` holds 10 FAIL rows. The dashboard then shows "Showing 1–10 of 26" with a FAIL filter on.
- Root-cause hypothesis: `page_findings` counts `WHERE scan_id = ?` without the filter clause, and uses that unfiltered total for the "past the end" check as well.
- Regression tests:
  - `tests/api/test_findings.py::test_filtered_findings_total_matches_filter`
  - `tests/e2e/specs/scans.spec.ts` › "BUG-06: range text shows the filtered total, not the unfiltered one"

## BUG-07 — Deleting a scan leaves findings in SQLite

- Severity / priority: Medium / P2
- Component: persistence
- Spec: deleting a scan removes its findings (cascade).
- Repro: complete an Acme scan of `998877665544`, DELETE it, then `SELECT COUNT(*) FROM findings WHERE scan_id = ?`.
- Expected: 0 rows.
- Actual: the scan row is gone and its finding rows remain, so storage grows and orphans accumulate.
- Root-cause hypothesis: the schema declares `ON DELETE CASCADE`, but SQLite only honours it with `PRAGMA foreign_keys = ON` per connection, and the connection code never sets it.
- Regression test: `tests/api/test_sql.py::test_delete_scan_cascades_findings`

## BUG-08 — Overlapping scan of a RUNNING account is accepted

- Severity / priority: Medium / P2
- Component: `POST /api/scans`
- Spec: 409 if an account already has a RUNNING scan.
- Repro: POST a scan for `445566778899` (800 ms simulated latency), then immediately POST the same account again.
- Expected: second response 409.
- Actual: second response 202 with a new scan id; both run.
- Root-cause hypothesis: there is no check of RUNNING scans for the requested accounts before `insert_scan`.
- Regression test: `tests/api/test_scans.py::test_overlapping_scan_of_running_account_is_409`

## BUG-09 — Presign accepts unsafe filenames

- Severity / priority: High / P1
- Component: `POST /api/uploads/presign`
- Spec: reject `../`, `/`, `\` and non-JSON content types with 422.
- Repro: presign `../escape.json`, `/tmp/x.json`, `foo/bar.json`, `a\b.json`. I also tried an empty and a blank filename.
- Expected: 422.
- Actual: 201 for all of them. A non-JSON content type is correctly rejected. The empty/blank filename rows are my own reading of "invalid filename"; the spec does not name them.
- Root-cause hypothesis: no validation on `filename`. The signed URL echoes it as `?path=<filename>`. The stored file is named after the upload id, so I could not turn this into an actual file write; the contract is still broken and a future change that uses the name would be exploitable.
- Regression test: `tests/api/test_uploads.py::test_presign_rejects_unsafe_filenames` (6 parameters)

## BUG-10 — Upload larger than 5 MiB is accepted

- Severity / priority: Medium / P2
- Component: `PUT /api/uploads/{id}/content`
- Spec: enforce `max_bytes` (5 MiB) with 413.
- Repro: presign reports `max_bytes: 5242880`. PUT a valid JSON body of 5 MiB plus a few bytes.
- Expected: 413.
- Actual: 200, status READY. A body of exactly `max_bytes` is accepted, which is correct (`test_payload_of_exactly_max_bytes_is_accepted`).
- Root-cause hypothesis: `max_upload_bytes` is returned to the caller but never compared with the body length in `store_content`.
- Regression test: `tests/api/test_uploads.py::test_upload_over_max_bytes_is_413`

## BUG-11 — Finding details render the resource description as HTML

- Severity / priority: Critical / P0
- Component: finding details dialog
- Spec: untrusted text is rendered safely, never as HTML.
- Repro: scan Acme, open `GCP-VPC-01` for `fw-vendor-rdp`. The description is `<img src=x onerror=alert('xss-probe')> vendor temp rule`.
- Expected: the string appears as text; no `<img>` node; no JS dialog.
- Actual: an `<img>` element is created inside the dialog.
- Root-cause hypothesis: `dangerouslySetInnerHTML` on `resource_description`.
- Regression test: `tests/e2e/specs/a11y-xss.spec.ts` › "BUG-11: a resource description is rendered as text, not HTML"

## BUG-12 — Delete dialog Cancel deletes the scan

- Severity / priority: High / P1
- Component: delete confirmation dialog
- Spec: Cancel and Escape never delete.
- Repro: open Delete on a completed scan and click Cancel.
- Expected: dialog closes, the scan stays.
- Actual: the scan is deleted. Escape behaves correctly, which narrows it to the Cancel button.
- Root-cause hypothesis: the Cancel button's `onClick` is the same `confirmDelete` handler as the Delete button.
- Regression test: `tests/e2e/specs/scans.spec.ts` › "BUG-12: Cancel in the delete dialog does not delete the scan"

## BUG-13 — Sign-out leaves the previous tenant's scan list in memory

- Severity / priority: High / P1
- Component: dashboard session cache
- Spec: sign-out clears credentials and cached tenant state.
- Repro: sign in as Acme admin and load `/scans`. Sign out without reloading. Sign in as Globex admin in the same tab while `GET /api/scans` is slow.
- Expected: only Globex scans are ever rendered.
- Actual: Acme scan rows are visible until Globex's own list arrives. A hard reload hides it because the cache is only in memory.
- Root-cause hypothesis: `cache.ts` keeps a module-level scans page that `signOut` never clears, and `ScansPage` seeds its state from it.
- Detection note: the test must stay in the SPA, hold the response with a route gate, and read the DOM once. A retrying assertion passes by accident once the real list arrives.
- Regression test: `tests/e2e/specs/scans.spec.ts` › "BUG-13: signing out clears the previous tenant scans before another org signs in"

## BUG-14 — Findings filters have no accessible name

- Severity / priority: Low / P3
- Component: scan detail filters
- Spec: the filter dropdowns for Status, Severity, Provider and Account are accessible.
- Repro: open a completed scan and run axe, or query `getByLabel('Status')`.
- Expected: each `<select>` has an accessible name.
- Actual: axe reports `select-name` (critical) on 4 nodes. This is the only serious axe violation on the scans list, scan detail and both dialogs, so the rest of the page is clean.
- Root-cause hypothesis: the label text is a `<span>` that is not tied to the `<select>` through `htmlFor` or `aria-label`.
- Regression tests:
  - `tests/e2e/specs/a11y-xss.spec.ts` › "BUG-14: scan detail filters have accessible names"
  - `tests/e2e/specs/a11y-xss.spec.ts` › "BUG-14: filter controls can be found by their label"

## BUG-15 — Severity filter is case-sensitive, the other filters are not

- Severity / priority: Low / P3
- Component: `GET /api/scans/{id}/findings` and the CSV export (same `_where_clause`)
- Spec: not stated explicitly. `status`, `provider`, `account_id` and `check_id` all ignore case, so I read this as an inconsistency rather than a design choice.
- Repro: on a full Acme scan, request `?severity=CRITICAL` (14 items) and `?severity=critical`.
- Expected: the same 14 items.
- Actual: 0 items for the lower-case value, with a 200.
- Root-cause hypothesis: `severity = ?` is used where the other fields use `lower(field) = lower(?)`.
- Regression test: `tests/api/test_findings.py::test_severity_filter_ignores_case`
