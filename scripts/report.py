"""Exception renewal / expiry report.

Reads the register and produces the tracking views and metrics from the
exception governance curriculum:

  Needs attention
    - Expired, not renewed   (Active, expiry_date already passed)
    - Review overdue         (Active, review_date already passed)
    - Fix plan overdue       (Active, fix target date already passed)
  Coming up
    - Expiring within 30 / 60 / 90 days
    - Reviews due within 30 days
  Oversight
    - Renewed 2+ times       (non-remediation pattern)
    - Active Critical / High
    - Active by owner
  Metrics
    - Active count, by severity, renewal distribution, revocation rate,
      median age of active exceptions

This is where "today" matters. The validator never looks at today's date;
the report is the only thing that does.

Usage:
    python scripts/report.py [folder] [--today YYYY-MM-DD] [--output report.md] [--csv register.csv]

--csv writes the full register (one row per exception) for auditors who want
a spreadsheet. "effective_status" shows Expired for Active records past expiry.

Exit code is always 0 unless the register can't be read. Whether the run
"needs attention" is written to $GITHUB_OUTPUT so the workflow can open an
issue, and the report is added to the run's summary page.
"""

import argparse
import csv
import os
import statistics
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from validate import DEFAULT_SCHEMA, REPO_ROOT, find_records, load_record, load_schema

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
EXPIRY_WINDOWS = [30, 60, 90]
REVIEW_WINDOW = 30


def d(value):
    return date.fromisoformat(value) if value else None


def load_register(folder, validator):
    """Return (valid records, list of skipped file messages)."""
    records, skipped = [], []
    for path in find_records(folder):
        record, error = load_record(path)
        if error:
            skipped.append(f"{path.name}: {error}")
            continue
        if any(True for _ in validator.iter_errors(record)):
            skipped.append(f"{path.name}: fails schema validation (run validate.py)")
            continue
        record["_file"] = path.name
        records.append(record)
    return records, skipped


def row(r, today, date_field):
    days = (d(r[date_field]) - today).days
    when = f"in {days} days" if days >= 0 else f"{-days} days ago"
    return (f"| {r['id']} | {r['severity']} | {r['type']} | {r['owner']['name']} | "
            f"{r[date_field]} ({when}) | {r['renewal_count']} |")


def table(records, today, date_field, label):
    if not records:
        return ["_None._", ""]
    lines = [
        f"| ID | Severity | Type | Owner | {label} | Renewals |",
        "|---|---|---|---|---|---|",
    ]
    lines += [row(r, today, date_field) for r in sorted(records, key=lambda r: r[date_field])]
    return lines + [""]


CSV_COLUMNS = [
    "id", "status", "effective_status", "type", "severity", "finding_refs",
    "owner", "owner_title", "requested_by", "approvers", "approval_date",
    "expiry_date", "days_to_expiry", "review_date", "renewal_count",
    "fix_owner", "fix_target_date", "file",
]


def effective_status(r, today):
    if r["status"] == "Active" and d(r["expiry_date"]) < today:
        return "Expired"
    return r["status"]


def register_rows(records, today):
    for r in sorted(records, key=lambda r: r["id"]):
        yield {
            "id": r["id"],
            "status": r["status"],
            "effective_status": effective_status(r, today),
            "type": r["type"],
            "severity": r["severity"],
            "finding_refs": "; ".join(r["finding_refs"]),
            "owner": r["owner"]["name"],
            "owner_title": r["owner"]["title"],
            "requested_by": r["requested_by"],
            "approvers": "; ".join(f"{a['name']} ({a['role']})" for a in r.get("approvers", [])),
            "approval_date": r.get("approval_date", ""),
            "expiry_date": r["expiry_date"],
            "days_to_expiry": (d(r["expiry_date"]) - today).days,
            "review_date": r["review_date"],
            "renewal_count": r["renewal_count"],
            "fix_owner": r["fix_plan"]["owner"],
            "fix_target_date": r["fix_plan"]["target_date"],
            "file": r["_file"],
        }


def write_csv(records, today, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(register_rows(records, today))


def register_table(records, today):
    if not records:
        return ["_The register is empty._", ""]
    lines = [
        "| ID | Status | Type | Severity | Findings | Owner | Approved | Expires | Next review | Renewals |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in register_rows(records, today):
        lines.append(
            f"| {row['id']} | {row['effective_status']} | {row['type']} | {row['severity']} | "
            f"{row['finding_refs']} | {row['owner']} | {row['approval_date'] or '-'} | "
            f"{row['expiry_date']} | {row['review_date']} | {row['renewal_count']} |"
        )
    return lines + [""]


def build_report(records, skipped, today):
    active = [r for r in records if r["status"] == "Active"]

    expired = [r for r in active if d(r["expiry_date"]) < today]
    review_overdue = [r for r in active if d(r["review_date"]) < today and r not in expired]
    fix_overdue = [r for r in active if d(r["fix_plan"]["target_date"]) < today]

    def expiring_between(lo, hi):
        return [r for r in active if lo < (d(r["expiry_date"]) - today).days <= hi]

    review_due = [r for r in active
                  if 0 <= (d(r["review_date"]) - today).days <= REVIEW_WINDOW]
    renewed_2plus = [r for r in active if r["renewal_count"] >= 2]
    crit_high = [r for r in active if r["severity"] in ("Critical", "High")]

    # Metrics
    by_severity = Counter(r["severity"] for r in active)
    renewal_dist = Counter(min(r["renewal_count"], 3) for r in active)
    reviews = [h for r in records for h in r.get("review_history", [])]
    revoked = sum(1 for h in reviews if h["outcome"] == "revoke")
    revocation_rate = f"{revoked / len(reviews):.0%}" if reviews else "n/a (no reviews yet)"
    ages = [(today - d(r["approval_date"])).days for r in active if r.get("approval_date")]
    median_age = f"{statistics.median(ages):.0f} days" if ages else "n/a"

    attention = len(expired) + len(review_overdue) + len(fix_overdue)

    out = [
        f"# Exception Renewal / Expiry Report — {today}",
        "",
        f"**{len(active)} active** exceptions out of {len(records)} in the register. "
        + (f"**{attention} item(s) need attention.**" if attention else "Nothing needs attention."),
        "",
        "## Needs attention",
        "",
        "### Expired, not renewed",
        "Past expiry but still Active. Renew (new decision), revoke, or close.",
        "",
        *table(expired, today, "expiry_date", "Expired"),
        "### Review overdue",
        "",
        *table(review_overdue, today, "review_date", "Review was due"),
        "### Fix plan overdue",
        "",
    ]
    if fix_overdue:
        out += ["| ID | Severity | Owner | Fix owner | Target |", "|---|---|---|---|---|"]
        out += [f"| {r['id']} | {r['severity']} | {r['owner']['name']} | "
                f"{r['fix_plan']['owner']} | {r['fix_plan']['target_date']} |"
                for r in sorted(fix_overdue, key=lambda r: r["fix_plan"]["target_date"])]
        out += [""]
    else:
        out += ["_None._", ""]

    out += ["## Coming up", ""]
    lo = 0
    for hi in EXPIRY_WINDOWS:
        out += [f"### Expiring in {lo + 1}–{hi} days", "",
                *table(expiring_between(lo, hi), today, "expiry_date", "Expires")]
        lo = hi
    out += [f"### Reviews due in the next {REVIEW_WINDOW} days", "",
            *table(review_due, today, "review_date", "Review due")]

    out += ["## Oversight", "",
            "### Renewed 2 or more times",
            "Second renewal needs a documented delay reason; third escalates to "
            "security leadership; fourth+ needs executive approval.", "",
            *table(renewed_2plus, today, "expiry_date", "Expires"),
            "### Active Critical / High", "",
            *table(crit_high, today, "expiry_date", "Expires"),
            "### Active by owner", ""]
    owners = Counter(r["owner"]["name"] for r in active)
    if owners:
        out += ["| Owner | Active exceptions |", "|---|---|"]
        out += [f"| {name} | {n} |" for name, n in owners.most_common()]
        out += [""]
    else:
        out += ["_None._", ""]

    out += ["## Metrics", "",
            "| Metric | Value | Healthy pattern |", "|---|---|---|",
            f"| Active exceptions | {len(active)} | Stable or declining |",
            "| Active by severity | "
            + ", ".join(f"{s} {by_severity.get(s, 0)}" for s in SEVERITY_ORDER)
            + " | Few Critical/High |",
            "| Renewal distribution | "
            + ", ".join(f"{'3+' if k == 3 else k}: {renewal_dist.get(k, 0)}" for k in range(4))
            + " | Most at 0–1, few at 3+ |",
            f"| Revocation rate | {revocation_rate} ({revoked} of {len(reviews)} reviews) "
            "| Non-zero; zero suggests rubber-stamping |",
            f"| Median age of active exceptions | {median_age} | Within allowed duration |",
            f"| Expired, not renewed | {len(expired)} | Zero |",
            ""]

    out += ["## Full register", "",
            "Every record, all statuses. 'Expired' is computed from the expiry date, "
            "not stored.", "",
            *register_table(records, today)]

    if skipped:
        out += ["## Skipped files", "These files were not included. Fix them with validate.py.", ""]
        out += [f"- {s}" for s in skipped] + [""]

    return "\n".join(out), attention


def main():
    parser = argparse.ArgumentParser(description="Exception renewal / expiry report.")
    parser.add_argument("folder", nargs="?", default="register", type=Path,
                        help="register folder, relative to the repo root (default: register)")
    parser.add_argument("--today", type=date.fromisoformat, default=date.today(),
                        help="report as of this date, YYYY-MM-DD (default: today)")
    parser.add_argument("--output", type=Path, help="also write the report to this file")
    parser.add_argument("--csv", type=Path, help="also write the full register as CSV")
    args = parser.parse_args()

    folder = REPO_ROOT / args.folder
    if not folder.is_dir():
        print(f"Error: {folder} is not a directory")
        return 1

    validator = Draft202012Validator(load_schema(DEFAULT_SCHEMA), format_checker=FormatChecker())
    records, skipped = load_register(folder, validator)
    text, attention = build_report(records, skipped, args.today)

    print(text)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    if args.csv:
        write_csv(records, args.today, args.csv)

    # GitHub Actions: show the report on the run page and tell later steps
    # whether anything needs attention.
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    if gh_output := os.environ.get("GITHUB_OUTPUT"):
        with open(gh_output, "a", encoding="utf-8") as f:
            f.write(f"attention={attention}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
