"""Validate exception register records.

Two layers:
  1. JSON Schema (schema/request-schema.json): structure, types, required fields.
  2. Governance rules (this file): cross-field policy the schema can't express,
     taken from the exception governance curriculum:
       - maximum duration by severity and exception type
       - review cadence by severity
       - approval authority matrix (severity x duration, plus exception type)
       - separation of duties (requester is never an approver; Critical needs 2;
         Low needs peer review)
       - renewal boundaries (3rd renewal -> security leadership, 4th+ -> CISO)
       - renewal count matches review history; status matches last review outcome

Rules never compare against today's date. Anything time-based (expired, due for
review) belongs in the report, otherwise valid records would start failing CI
the day they expire.

Usage:
    python scripts/validate.py <folder> [--schema PATH]

Exit code: 0 if every file passes, 1 if any file fails. Warnings never fail.
"""

import argparse
import json
import os
import sys
from datetime import date
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, SchemaError

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA = REPO_ROOT / "schema" / "request-schema.json"

# ---------------------------------------------------------------------------
# Policy (from the curriculum). Change these in one place.
# ---------------------------------------------------------------------------

# Maximum days from the latest decision (approval or renewal) to expiry.
MAX_DAYS_BY_SEVERITY = {"Critical": 90, "High": 180, "Medium": 365, "Low": 365}
MAX_DAYS_BY_TYPE = {
    "temporary_deferral": 90,
    "risk_acceptance": 365,
    "compensating_control": 365,
}

# Maximum days between reviews (monthly / quarterly / semi-annual / annual,
# with a little slack for month length).
REVIEW_CADENCE_DAYS = {"Critical": 31, "High": 92, "Medium": 183, "Low": 366}

# Minimum number of distinct approvers.
# Critical: separation of duties requires two. Low: analyst + peer review.
MIN_APPROVERS = {"Critical": 2, "High": 1, "Medium": 1, "Low": 2}

# Ranked security ladder. A higher rank satisfies a lower-rank requirement.
SECURITY_LADDER = [
    "analyst",
    "vuln_mgmt_lead",
    "security_manager",
    "security_director",
    "ciso",
    "executive",
]

# Who must approve each exception type (on top of the severity matrix).
TYPE_APPROVER = {
    "risk_acceptance": "risk_owner",
    "temporary_deferral": "security_manager",
    "compensating_control": "security_engineering",
}

# Words that suggest the owner is a team alias, not a named person.
TEAM_ALIAS_WORDS = {"team", "group", "committee", "department", "dept", "squad", "security", "ops"}

# Statuses whose approvers are checked against the approval matrix.
CHECK_AUTHORITY_STATUSES = {"Active"}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_schema(schema_path):
    with open(schema_path, "r", encoding="utf-8") as f:
        return json.load(f)


def find_records(folder_path):
    return sorted(folder_path.glob("*.json"))


def load_record(file_path):
    """Return (record, None) on success or (None, error message) on failure."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            return json.load(f), None
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
        return None, f"Could not read file: {e}"


def schema_errors(record, validator):
    errors = sorted(validator.iter_errors(record), key=lambda e: list(e.path))
    return [f"{e.json_path}: {e.message}" for e in errors]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def to_date(value):
    return date.fromisoformat(value) if value else None


def history(record):
    """Review history with dates converted, in file order."""
    return [
        {**entry, "date": to_date(entry["date"])}
        for entry in record.get("review_history", [])
    ]


def decision_date(record):
    """Date of the latest decision that set the current expiry.

    Renewal is a new decision, so duration and authority are measured from the
    last 'renew' or 'modify' review, or from the original approval.
    """
    dates = [to_date(record.get("approval_date"))]
    dates += [h["date"] for h in history(record) if h["outcome"] in ("renew", "modify")]
    dates = [d for d in dates if d is not None]
    return max(dates) if dates else None


def last_review_date(record):
    entries = history(record)
    return entries[-1]["date"] if entries else None


def satisfies(role, required):
    """True if an approver with `role` can fill a slot that needs `required`."""
    if role == required:
        return True
    if role in SECURITY_LADDER and required in SECURITY_LADDER:
        return SECURITY_LADDER.index(role) >= SECURITY_LADDER.index(required)
    return False


def required_roles(record, duration_days):
    """Approval matrix: roles that must sign off on this record."""
    severity = record["severity"]
    d = duration_days

    if severity == "Critical":
        roles = {"security_director"} if d <= 30 else {"risk_owner", "ciso"}
    elif severity == "High":
        roles = {"security_manager"} if d <= 90 else {"security_director", "asset_owner"}
    elif severity == "Medium":
        # Curriculum defines Medium only up to 180 days. Longer Medium
        # exceptions are escalated one level as a policy choice.
        roles = {"vuln_mgmt_lead"} if d <= 180 else {"security_manager"}
    else:  # Low
        roles = {"analyst"}

    roles.add(TYPE_APPROVER[record["type"]])

    # Renewal boundaries: 3rd renewal escalates to security leadership,
    # 4th+ needs executive approval.
    renewals = record["renewal_count"]
    if renewals >= 3:
        roles.add("security_director")
    if renewals >= 4:
        roles.add("ciso")

    # Drop requirements already implied by a stricter one on the ladder
    # (a security_director requirement makes a security_manager one redundant).
    return {
        r for r in roles
        if not any(other != r and satisfies(other, r) for other in roles)
    }


def assign_approvers(slots, approvers):
    """Try to fill every required slot with a different approver.

    Returns the list of slots that could not be filled.
    """
    slots = sorted(slots)
    best_unfilled = list(slots)

    def search(i, used, unfilled):
        nonlocal best_unfilled
        if i == len(slots):
            if len(unfilled) < len(best_unfilled):
                best_unfilled = list(unfilled)
            return
        filled = False
        for idx, a in enumerate(approvers):
            if idx not in used and satisfies(a["role"], slots[i]):
                filled = True
                search(i + 1, used | {idx}, unfilled)
        if not filled:
            search(i + 1, used, unfilled + [slots[i]])

    search(0, frozenset(), [])
    return best_unfilled


# ---------------------------------------------------------------------------
# Governance rules. Each takes a schema-valid record and returns
# (errors, warnings) as two lists of strings.
# ---------------------------------------------------------------------------

def rule_date_order(record):
    errors = []
    expiry = to_date(record["expiry_date"])
    review = to_date(record["review_date"])
    approval = to_date(record.get("approval_date"))

    if review >= expiry:
        errors.append(f"review_date {review} must be before expiry_date {expiry}")
    if approval and approval >= expiry:
        errors.append(f"approval_date {approval} must be before expiry_date {expiry}")
    if approval and review <= approval:
        errors.append(f"review_date {review} must be after approval_date {approval}")

    entries = history(record)
    for prev, cur in zip(entries, entries[1:]):
        if cur["date"] < prev["date"]:
            errors.append(f"review_history is out of order ({prev['date']} then {cur['date']})")
    if approval and entries and entries[0]["date"] < approval:
        errors.append(f"review_history starts {entries[0]['date']}, before approval_date {approval}")
    return errors, []


def rule_duration(record):
    base = decision_date(record)
    if base is None:  # not decided yet (Submitted)
        return [], []
    expiry = to_date(record["expiry_date"])
    days = (expiry - base).days
    limit = min(MAX_DAYS_BY_SEVERITY[record["severity"]], MAX_DAYS_BY_TYPE[record["type"]])
    if days > limit:
        return [f"exception runs {days} days from {base} but {record['severity']} "
                f"{record['type']} allows at most {limit}"], []
    return [], []


def rule_review_cadence(record):
    if record["status"] != "Active":
        return [], []
    review = to_date(record["review_date"])
    base = last_review_date(record) or to_date(record.get("approval_date"))
    errors = []
    if base:
        if review <= base:
            errors.append(f"next review_date {review} must be after the last review/approval {base}")
        cadence = REVIEW_CADENCE_DAYS[record["severity"]]
        gap = (review - base).days
        if gap > cadence:
            errors.append(f"review_date is {gap} days after {base}; {record['severity']} "
                          f"exceptions must be reviewed every {cadence} days")
    return errors, []


def rule_risk_reduction(record):
    pre = record["risk_rating_pre_control"]
    post = record["risk_rating_post_control"]
    if post >= pre:
        return [f"risk_rating_post_control {post} must be lower than "
                f"risk_rating_pre_control {pre}; the controls don't reduce risk"], []
    return [], []


def rule_separation_of_duties(record):
    approvers = record.get("approvers", [])
    if not approvers:
        return [], []
    errors = []
    names = [a["name"].strip().lower() for a in approvers]
    if record["requested_by"].strip().lower() in names:
        errors.append(f"requester '{record['requested_by']}' cannot also be an approver")
    if len(set(names)) != len(names):
        errors.append("the same person appears more than once in approvers")
    if record["status"] in CHECK_AUTHORITY_STATUSES:
        minimum = MIN_APPROVERS[record["severity"]]
        if len(set(names)) < minimum:
            errors.append(f"{record['severity']} exceptions need at least {minimum} "
                          f"different approvers, found {len(set(names))}")
    return errors, []


def rule_approval_authority(record):
    if record["status"] not in CHECK_AUTHORITY_STATUSES:
        return [], []
    base = decision_date(record)
    days = (to_date(record["expiry_date"]) - base).days
    needed = required_roles(record, days)
    missing = assign_approvers(needed, record["approvers"])
    if missing:
        return [f"approval authority not met for {record['severity']} {record['type']} "
                f"({days} days, renewal {record['renewal_count']}): missing "
                f"{', '.join(sorted(missing))}"], []
    return [], []


def rule_renewal_history(record):
    errors = []
    entries = history(record)
    renews = sum(1 for h in entries if h["outcome"] == "renew")
    if renews != record["renewal_count"]:
        errors.append(f"renewal_count is {record['renewal_count']} but review_history "
                      f"has {renews} 'renew' outcome(s)")

    status = record["status"]
    last = entries[-1]["outcome"] if entries else None
    expected_status = {"revoke": "Revoked", "close": "Closed"}
    if last in expected_status and status != expected_status[last]:
        errors.append(f"last review outcome was '{last}' but status is '{status}'")
    if status == "Revoked" and last != "revoke":
        errors.append("status is Revoked but the last review outcome is not 'revoke'")
    if status == "Closed" and last != "close":
        errors.append("status is Closed but the last review outcome is not 'close'")
    return errors, []


def rule_owner_is_person(record):
    name = record["owner"]["name"]
    words = set(name.lower().replace("-", " ").split())
    if len(words) < 2 or words & TEAM_ALIAS_WORDS:
        return [], [f"owner '{name}' looks like a team alias; the owner should be a named individual"]
    return [], []


def rule_fix_plan(record):
    target = to_date(record["fix_plan"]["target_date"])
    expiry = to_date(record["expiry_date"])
    if target > expiry:
        return [], [f"fix_plan target {target} is after expiry {expiry}; "
                    f"this exception will need a renewal"]
    return [], []


def rule_escalation_notice(record):
    n = record["renewal_count"]
    if n >= 4:
        return [], [f"renewal {n}: functioning as a permanent acceptance; "
                    f"consider a scope or architecture change"]
    if n == 3:
        return [], ["renewal 3: pattern of non-remediation, escalated to security leadership"]
    return [], []


RULES = [
    rule_date_order,
    rule_duration,
    rule_review_cadence,
    rule_risk_reduction,
    rule_separation_of_duties,
    rule_approval_authority,
    rule_renewal_history,
    rule_owner_is_person,
    rule_fix_plan,
    rule_escalation_notice,
]


def rule_errors(record):
    errors, warnings = [], []
    for rule in RULES:
        e, w = rule(record)
        errors += e
        warnings += w
    return errors, warnings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

IN_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"


def report(path, level, messages):
    """Print messages; in GitHub Actions also emit file annotations."""
    for m in messages:
        print(f"    {level}: {m}")
        if IN_ACTIONS:
            try:
                rel = path.resolve().relative_to(REPO_ROOT)
            except ValueError:
                rel = path
            print(f"::{level.lower()} file={rel}::{m}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Validate exception register records.")
    parser.add_argument("folder", type=Path, help="folder of .json records, relative to the repo root")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA, help="path to the JSON schema")
    args = parser.parse_args()

    try:
        schema = load_schema(args.schema)
        Draft202012Validator.check_schema(schema)
    except (OSError, json.JSONDecodeError) as e:
        print(f"Could not load schema {args.schema}: {e}")
        return 1
    except SchemaError as e:
        print(f"Invalid schema: {e.message}")
        return 1
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    folder = REPO_ROOT / args.folder
    if not folder.is_dir():
        print(f"Error: {folder} is not a directory")
        return 1

    files = find_records(folder)
    failed = 0
    warned = 0
    seen_ids = {}

    for path in files:
        record, load_error = load_record(path)
        if load_error:
            print(f"FAIL: {path.name}")
            report(path, "Error", [load_error])
            failed += 1
            continue

        errors = schema_errors(record, validator)
        warnings = []
        if not errors:
            errors, warnings = rule_errors(record)
            record_id = record["id"]
            if record_id in seen_ids:
                errors.append(f"duplicate id {record_id} (also in {seen_ids[record_id]})")
            else:
                seen_ids[record_id] = path.name

        if errors:
            print(f"FAIL: {path.name}")
            report(path, "Error", errors)
            failed += 1
        else:
            print(f"PASS: {path.name}")
        if warnings:
            report(path, "Warning", warnings)
            warned += 1

    print(f"\n{len(files) - failed} of {len(files)} file(s) passed, "
          f"{failed} failed, {warned} with warnings.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
