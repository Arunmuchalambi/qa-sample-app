# Mini Gauntlet defect reports

Build: rc-2.4.0. Environment: API on `:8000`, dashboard on `:3000`, shipped inventories dated `2026-11-01T00:00:00Z`. IDs below match the xfail / `test.fail` markers in the suite.

## BUG-01 — AWS security group open to IPv6 SSH is reported PASS

- Severity: Critical
- Component: `AWS-EC2-01`
- Spec: FAIL if ingress allows port 22 or 3389 over tcp/-1 from `0.0.0.0/0` or `::/0`.
- Repro:
  1. Sign in as Acme admin and scan account `445566778899`.
  2. Open finding for `sg-acme-ssh-v6`.
- Expected: FAIL. Inventory rule is tcp/22 from `::/0` only.
- Actual: PASS, details `No ingress rule exposes SSH or RDP to the internet`.
- Evidence: live scan `GET /api/scans/{id}/findings`; unit inventory assertion.
- Root cause: `INTERNET_CIDRS` is only `("0.0.0.0/0",)`. The collector already copies `Ipv6Ranges` into `cidrs`, so the miss is in the check, not collection.
- Test: `test_ec2_ssh_open_ipv6_fails`, `test_acme_ipv6_bastion_fails`

## BUG-02 — IAM key aged exactly 90 days is FAIL

- Severity: Medium
- Component: `AWS-IAM-01`
- Spec: FAIL only when age is greater than 90 days. Exactly 90 days is PASS.
- Repro: Scan Acme AWS prod. Inspect `deploy-bot` (`created_at` `2026-08-03T00:00:00Z`, snapshot `2026-11-01T00:00:00Z`).
- Expected: PASS.
- Actual: FAIL, `Active access key AKIAEXAMPLE0001 is 90 days old`.
- Root cause: `if age >= MAX_KEY_AGE` (90 days). Spec wants `>`.
- Test: `test_iam_exactly_90_days_passes`, `test_acme_deploy_bot_exactly_90_days_passes`

## BUG-03 — One malformed resource aborts the rest of the collection

- Severity: High
- Component: scanner `run_collection`
- Spec: one malformed record emits CANNOT_SCAN and remaining resources still scan.
- Repro: Upload three S3 buckets: good, `public_access_block: "nope"`, good. Scan that upload.
- Expected: PASS, CANNOT_SCAN, PASS.
- Actual: PASS for `good-locked`, CANNOT_SCAN for `broken`, no finding for `also-good`.
- Root cause: the `except` path appends one CANNOT_SCAN and leaves the `for` loop.
- Test: `test_malformed_record_does_not_abort_rest`, `test_uploaded_malformed_bucket_does_not_hide_later_resources`

## BUG-04 — Findings CSV is readable across tenants

- Severity: Critical
- Component: `GET /api/scans/{id}/findings.csv`
- Spec: cross-tenant scan/finding/CSV/delete access returns 404.
- Repro: Create an Acme scan. Call the CSV URL with `X-API-Key: globex-admin-key-01`.
- Expected: 404.
- Actual: 200 and the full Acme CSV body. JSON scan/findings/delete correctly return 404.
- Root cause: CSV handler calls `db.get_scan_by_id` and never checks `org_id`.
- Test: `test_cross_tenant_csv_is_404`

## BUG-05 — Viewer can delete scans

- Severity: High
- Component: `DELETE /api/scans/{id}`
- Spec: viewer mutating routes, including DELETE, return 403.
- Repro: Acme admin creates a scan. Acme viewer calls DELETE.
- Expected: 403, scan still present.
- Actual: 204, subsequent GET is 404. The dashboard also leaves Delete enabled for viewers.
- Root cause: delete route depends on `require_principal`, not `require_admin`.
- Test: `test_viewer_cannot_delete_scan`

## BUG-06 — Findings `total` ignores filters

- Severity: Medium
- Component: `GET /api/scans/{id}/findings`
- Spec: `total` equals the matching count.
- Repro: Full Acme scan. Request `?status=FAIL`.
- Expected: `total` equals `counts.FAIL` (10 on the shipped snapshot).
- Actual: `total` stayed 26 while `items` contained 10 FAIL rows.
- Root cause: `page_findings` counts `WHERE scan_id = ?` without the filter clause.
- Test: `test_filtered_findings_total_matches_filter`

## BUG-07 — Deleting a scan leaves findings in SQLite

- Severity: Medium
- Component: persistence
- Spec: cascade delete integrity.
- Repro: Complete a Globex scan, DELETE it, query `findings` for that `scan_id`.
- Expected: zero finding rows.
- Actual: scan row gone, 2 finding rows remain. `PRAGMA foreign_keys` is 0.
- Root cause: schema declares `ON DELETE CASCADE`, but connections never enable foreign keys, and `delete_scan` only deletes from `scans`.
- Test: `test_delete_scan_cascades_findings`

## BUG-08 — Overlapping scan of a RUNNING account is accepted

- Severity: Medium
- Component: `POST /api/scans`
- Spec: 409 if an account already has a RUNNING scan.
- Repro: POST a full Acme scan, immediately POST again.
- Expected: second response 409.
- Actual: second 202 with a new scan id.
- Test: `test_overlapping_scan_of_running_account_is_409`

## BUG-09 — Presign accepts path-traversal filenames

- Severity: High
- Component: `POST /api/uploads/presign`
- Spec: reject `../`, `/`, `\`, and non-JSON types with 422.
- Repro: Presign `../escape.json`, `/tmp/x.json`, `foo/bar.json`, `a\b.json`.
- Expected: 422.
- Actual: 201. Non-JSON content type is correctly 422. Stored object is still keyed by upload id, but the contract is still broken and the signed URL echoes the raw path.
- Test: `test_presign_rejects_path_traversal`

## BUG-10 — Upload larger than 5 MiB is accepted

- Severity: Medium
- Component: `PUT /api/uploads/{id}/content`
- Spec: enforce `max_bytes` (5 MiB) with 413.
- Repro: Presign reports `max_bytes: 5242880`. PUT a 5 MiB + payload.
- Expected: 413.
- Actual: 200 READY.
- Test: `test_upload_over_max_bytes_is_413`

## BUG-11 — Finding details render resource description as HTML

- Severity: Critical
- Component: finding details dialog
- Spec: render untrusted text safely, never HTML.
- Repro: Open `fw-vendor-rdp`. Description is `<img src=x onerror=alert('xss-probe')> vendor temp rule`.
- Expected: the string shown as text, no `<img>` node.
- Actual: `dangerouslySetInnerHTML` on `resource_description`.
- Test: `finding details render untrusted resource descriptions as text`

## BUG-12 — Delete dialog Cancel deletes the scan

- Severity: High
- Component: delete modal
- Spec: Cancel/Escape never deletes.
- Repro: Open Delete on a completed scan, click Cancel.
- Expected: dialog closes, scan remains.
- Actual: Cancel calls the same `confirmDelete` handler as Delete.
- Test: `delete dialog Cancel does not delete the scan`

## BUG-13 — Sign-out leaves the previous tenant’s scan cache

- Severity: High
- Component: dashboard session cache
- Spec: sign-out clears credentials and all cached tenant state.
- Repro: Sign in as Acme admin and load `/scans`. Sign out without reloading. Sign in as Globex admin in the same tab. Delay `GET /api/scans` so the first paint is whatever the page already holds.
- Expected: Globex list only; no Acme scan ids.
- Actual: `cache.ts` keeps a module-level `scansPageCache` that `signOut` never clears. `ScansPage` seeds React state from that cache, so Globex briefly sees Acme rows until the delayed request returns. A hard refresh hides it because the cache is only in memory.
- Test: `signing out clears tenant cache before another org signs in`

## BUG-14 — Finding filters are not labelled for assistive tech

- Severity: Low
- Component: scan detail filters
- Spec: accessible filter dropdowns for Status, Severity, Provider, Account.
- Repro: Open a completed scan and query `getByLabel('Status')`.
- Expected: each `<select>` has an accessible name.
- Actual: labels are `<span class="filter-label">` with no `htmlFor` / `aria-label`.
- Test: `scans page exposes labelled filter controls after a scan exists`
