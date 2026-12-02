# Test fixtures

Run from the repo root:
You may need to start a python venv before running.

```
python scripts/validate.py tests/valid                 # exit 0, every file PASS
python scripts/validate.py tests/invalid               # exit 1, every file FAIL with the reason below
python scripts/validate.py tests/invalid-duplicate-id  # exit 1, exception-b.json FAILs as a duplicate
```

Each invalid file breaks exactly one thing, so it should fail with exactly one error.

## tests/valid

| File | What it proves |
|---|---|
| valid-active-high-risk-acceptance.json | Baseline: High risk acceptance, 90 days, security manager + risk owner |
| valid-submitted-critical.json | A request with no approvers yet passes; authority isn't checked until Active |
| valid-active-critical-renewed.json | Renewal: duration measured from the renewal date; Critical > 30 days needs risk owner + CISO, 2+ approvers |
| valid-closed-low-deferral.json | Closed record with a matching 'close' review; Low needs peer review (2 approvers) |
| valid-rejected-medium.json | Rejected record records who decided and when |

## tests/invalid

| File | Expected error |
|---|---|
| invalid-active-no-approvers.json | $: 'approvers' is a required property |
| invalid-approver-unknown-role.json | $.approvers[0].role: 'manager' is not one of ['analyst', 'vuln_mgmt_lead', 'security_manager', 'security_director', 'ciso', 'executive', 'risk_owner', 'asset_owner', 'security_engineering'] |
| invalid-broken-syntax.json | Could not read file: Expecting ',' delimiter: line 5 column 5 (char 86) |
| invalid-critical-single-approver.json | Critical exceptions need at least 2 different approvers, found 1 |
| invalid-date-format.json | $.expiry_date: '01/30/2027' is not a 'date' |
| invalid-deferral-too-long.json | exception runs 120 days from 2026-11-01 but Medium temporary_deferral allows at most 90 |
| invalid-empty-finding-refs.json | $.finding_refs: [] should be non-empty |
| invalid-exceeds-severity-max.json | exception runs 200 days from 2026-11-01 but High risk_acceptance allows at most 180 |
| invalid-extra-field.json | $: Additional properties are not allowed ('expiry_dte' was unexpected) |
| invalid-id-format.json | $.id: 'EXC-42' does not match '^EXC-[0-9]{4}-[0-9]{3}$' |
| invalid-impossible-date.json | $.expiry_date: '2027-02-30' is not a 'date' |
| invalid-insufficient-authority.json | approval authority not met for High risk_acceptance (90 days, renewal 0): missing security_manager |
| invalid-missing-owner.json | $: 'owner' is a required property |
| invalid-missing-residual-risk.json | $: 'residual_risk' is a required property |
| invalid-owner-missing-title.json | $.owner: 'title' is a required property |
| invalid-post-risk-not-lower.json | risk_rating_post_control 16 must be lower than risk_rating_pre_control 16; the controls don't reduce risk |
| invalid-renewal-count-mismatch.json | renewal_count is 1 but review_history has 0 'renew' outcome(s) |
| invalid-renewed-no-history.json | $: 'review_history' is a required property |
| invalid-requester-is-approver.json | requester 'Maria Lopez' cannot also be an approver |
| invalid-review-after-expiry.json | review_date 2027-01-31 must be before expiry_date 2027-01-30 |
| invalid-review-cadence.json | review_date is 70 days after 2026-11-01; Critical exceptions must be reviewed every 31 days |
| invalid-risk-out-of-range.json | $.risk_rating_pre_control: 30 is greater than the maximum of 25 |
| invalid-second-renewal-no-delay-reason.json | $.fix_plan: 'delay_reason' is a required property |
| invalid-severity-lowercase.json | $.severity: 'high' is not one of ['Critical', 'High', 'Medium', 'Low'] |
| invalid-status-expired.json | $.status: 'Expired' is not one of ['Submitted', 'Rejected', 'Active', 'Revoked', 'Closed'] |
| invalid-status-history-mismatch.json | last review outcome was 'revoke' but status is 'Active' |
| invalid-third-renewal-not-escalated.json | approval authority not met for High risk_acceptance (90 days, renewal 3): missing security_director |
| invalid-type-false-positive.json | $.type: 'false_positive' is not one of ['risk_acceptance', 'temporary_deferral', 'compensating_control'] |
