# Release recommendation — Mini Gauntlet rc-2.4.0

**Decision: No-Go.**

I would not ship this RC to a shared staging tenant, and I would not use its posture score for a customer-facing readout.

## Why

The scanner misses a public IPv6 SSH rule (`sg-acme-ssh-v6` comes back PASS). That is a false sense of safety on a CRITICAL check.

Two defects leak or destroy another user’s data:

- Globex can download Acme’s findings CSV with only a scan id.
- A viewer can DELETE scans, and the delete dialog’s Cancel button also deletes.

The finding drawer injects inventory text as HTML. The shipped Acme snapshot already contains an `<img … onerror=…>` description, so this is not a theoretical payload.

Sign-out does not drop the in-memory scan cache, so a second organisation can see the previous tenant’s list until a full reload.

Those five issues are enough for No-Go even if the rest of the catalog behaved.

## What did work

Unauthenticated API calls return 401. API keys map to the right org. Password + TOTP issues a bearer token; replaying the MFA challenge returns 401; six bad codes return 429. Viewer POST scan / presign return 403. JSON scan/finding/delete for the other org return 404. Empty, duplicate, and unknown `account_ids` return 422. Score math on a finished scan matches `round(100 * PASS / (PASS+FAIL), 1)` with CANNOT_SCAN left out. CSV formula values are prefixed with `'`. Missing collections produce no findings. AccessDenied on sandbox IAM produces one CANNOT_SCAN with a null resource id.

## Score caveat

A full Acme scan currently reports PASS 14 / FAIL 10 / CANNOT_SCAN 2 / score 58.3. Two compensating check bugs (IPv6 SSH counted PASS, 90-day key counted FAIL) leave that headline number looking plausible while individual CRITICAL/MEDIUM rows are wrong. Do not treat 58.3 as an audited score.

## Conditions for a later Go

1. Fix BUG-01, BUG-04, BUG-05, BUG-11, BUG-12, BUG-13 before any tenant other than a locked-down lab.
2. Fix BUG-03 so one bad inventory row cannot hide later resources.
3. Re-run the suite; every current strict xfail / `test.fail` should flip to a real pass without weakening assertions.
4. Recompute Acme expected findings from the spec after those scanner fixes.

Until then, keep rc-2.4.0 as an internal test target only.
