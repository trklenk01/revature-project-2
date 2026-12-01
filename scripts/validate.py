import argparse
from datetime import date
import json
import jsonschema
from jsonschema import FormatChecker, SchemaError
from pathlib import Path
import sys

MAX_EXCEPTION_DAYS = 365

def load_schema(schema_path):
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)
    return schema
    # returns schema as a dict

def find_records(folder_path):
    file_list = []
    for file in folder_path.glob("*.json"):
        file_list.append(file)
    return sorted(file_list)
    # returns a sorted list of paths

def load_record(file_path):
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            record = json.load(f)
            return (record, None)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
        return (None, str(e))
    # returns the data or an error if it doesn't parse

def schema_errors(record, validator):
    errors = []
    for error in validator.iter_errors(record):
        errors.append(f"Path: {error.json_path} | Message: {error.message}")
    return errors
    # returns a list of error strings

def rule_errors(record):
    approved = False
    rule_violations = []
    request_id = record.get("id")
    expiry_date = date.fromisoformat(record.get("expiry_date"))
    review_date = date.fromisoformat(record.get("review_date"))
    if "approval_date" in record:
        approval_date = date.fromisoformat(record.get("approval_date"))
        approved = True
    pre_risk = record.get("risk_rating_pre_control")
    post_risk = record.get("risk_rating_post_control")
    if review_date >= expiry_date:
        rule_violations.append(f"Review date {review_date} is on or after expiry date {expiry_date} for request {request_id}")
    if approved and approval_date >= expiry_date:
        rule_violations.append(f"Approval date {approval_date} is on or after expiry date {expiry_date} for request {request_id}")
    if post_risk >= pre_risk:
        rule_violations.append(f"Post control risk rating {post_risk} is equal or higher to pre control risk rating {pre_risk} for request {request_id}")
    if approved and (expiry_date - approval_date).days > MAX_EXCEPTION_DAYS:
        rule_violations.append(f"Exception lifetime is too long for request {request_id}")
    # returns a list of error strings
    return rule_violations

def main():
    # returns exit code: 0 for pass, 1 for fail
    parser = argparse.ArgumentParser(description="Process a target folder.")
    parser.add_argument("folderpath", type=Path)
    args = parser.parse_args()
    file_list = []
    error_count = 0
    script_path = Path(__file__).resolve().parent
    rel_path = script_path.parent / "schema" / "request-schema.json"
    schema = load_schema(rel_path)
    seen_ids = {}
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
        print("Schema is valid!")
    except SchemaError as e:
        print(f"Invalid schema: {e.message}")
        return 1
    validator = jsonschema.Draft202012Validator(schema, format_checker=FormatChecker())
    folder_path = script_path.parent / args.folderpath
    if folder_path.is_dir():
        file_list = find_records(folder_path)    
    else:
        print("Error. Not a directory")
        return 1
    for f in file_list:
        data, error = load_record(f)
        if error is not None:
            print(error + f" at {f.name}")
            error_count = error_count + 1
            continue
        record_id = data.get("id")
        per_file_errors = schema_errors(data, validator)
        if len(per_file_errors) != 0:
            error_count = error_count + 1
            for e in per_file_errors:
                print(f"FAIL {e} for {f.name} \n")
        else:
            file_errors = rule_errors(data)
            if record_id in seen_ids:
                file_errors.append(f"Duplicate files {f.name} and {seen_ids.get(record_id)} for request id {record_id}")
            else:
                seen_ids[record_id] = f.name
            if len(file_errors) == 0:
                print(f"PASS: {f.name}")
            else:
                print(f"FAIL: {f.name}")
                error_count = error_count + 1
                for e in file_errors:
                    print(f"Error: {e}")
            
    print(f"Check ran with {error_count} errors.")
    if error_count == 0:
        return 0
    else:
        return 1

    
    

if __name__ == "__main__":
    sys.exit(main())