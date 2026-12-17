"""Load security findings in AWS Security Finding Format (ASFF).

ASFF is the JSON format used by AWS Security Hub. Prowler can write it
too (`prowler aws --output-formats json-asff`). This module reads a
findings file, drops findings that no longer need attention, and turns
each remaining finding into a small, flat dict the rest of the project
can use.

The two file shapes you will see:

    Security Hub  (aws securityhub get-findings):  {"Findings": [ ... ]}
    Prowler       (json-asff output):              [ ... ]
"""

import json

# Severity labels from least to most serious.
SEVERITY_LEVELS = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def severity_label(severity):
    """Return a severity label such as "HIGH" from an ASFF Severity dict.

    Most findings have a "Label". Some older or third-party findings only
    have "Normalized", a number from 0 to 100, which AWS maps to labels:
        0 -> INFORMATIONAL, 1-39 -> LOW, 40-69 -> MEDIUM,
        70-89 -> HIGH, 90-100 -> CRITICAL
    """
    severity = severity or {}
    if severity.get("Label"):
        return severity["Label"].upper()

    score = severity.get("Normalized")
    if score is None:
        return "INFORMATIONAL"
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "INFORMATIONAL"


def is_active(raw):
    """Return True if this ASFF finding still needs attention.


    Return False if ANY of these is true:
      - raw["RecordState"] is "ARCHIVED"            (the resource is gone)
      - raw["Compliance"]["Status"] is "PASSED"     (the check passed)
      - raw["Workflow"]["Status"] is "RESOLVED" or "SUPPRESSED"
                                                    (someone closed it or
                                                     accepted the risk)
    Otherwise return True.

    Watch out: any of these fields can be missing (Prowler often leaves
    out Workflow). A missing field means "nothing says it's closed", so
    the finding counts as active.
    """
    if raw.get("RecordState") == "ARCHIVED":
        return False

    compliance_status = (raw.get("Compliance") or {}).get("Status")
    if compliance_status == "PASSED":
        return False

    workflow_status = (raw.get("Workflow") or {}).get("Status")
    if workflow_status in {"RESOLVED", "SUPPRESSED"}:
        return False

    return True   


def normalize_finding(raw):
    """Turn one ASFF finding into a flat dict.


    Use the FIRST entry in raw["Resources"] for the resource fields.
    Return a dict with exactly these keys:

        "id"             raw["Id"]
        "title"          raw["Title"]
        "description"    raw["Description"], or "" if missing
        "severity"       severity_label(raw["Severity"])
        "types"          raw["Types"], or [] if missing
        "resource_type"  the resource's "Type"
        "resource_id"    the resource's "Id"
        "region"         the resource's "Region"; if missing, raw["Region"];
                         if that's missing too, ""
        "tags"           the resource's "Tags", or {} if missing or None
        "remediation"    raw["Remediation"]["Recommendation"]["Text"],
                         or "" if any part of that path is missing

    Keep the tags exactly as they are, even ones that look suspicious.
    The loader's job is to read the data faithfully. Untrusted text is
    handled later: the ranking uses fixed rules, and llm.py wraps the
    finding in <finding_data> tags before sending it to the model.
    """
    resources = raw.get("Resources") or []
    resource = resources[0] if resources else {}

    recommendation = (raw.get("Remediation") or {}).get("Recommendation") or {}

    return {
        "id": raw["Id"],
        "title": raw["Title"],
        "description": raw.get("Description") or "",
        "severity": severity_label(raw.get("Severity")),
        "types": raw.get("Types") or [],
        "resource_type": resource.get("Type", ""),
        "resource_id": resource.get("Id", ""),
        "region": resource.get("Region") or raw.get("Region") or "",
        "tags": resource.get("Tags") or {},
        "remediation": recommendation.get("Text") or "",
    }


def load_findings(path):
    """Read an ASFF file and return a list of normalized, active findings.

 

    1. Open the file (encoding="utf-8") and parse it with json.load().
    2. If the result is a dict, the findings are under its "Findings" key
       (Security Hub). If it's a list, the list IS the findings (Prowler).
       If it's neither shape, raise ValueError with a short message.
    3. Keep only the findings where is_active() is True, and return
       normalize_finding() of each one, in the same order as the file.
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict):
        raw_findings = data.get("Findings")
        if not isinstance(raw_findings, list):
            raise ValueError("ASFF dict must contain a 'Findings' list")
    elif isinstance(data, list):
        raw_findings = data
    else:
        raise ValueError(f"Expected ASFF dict or list, got {type(data).__name__}")

    return [normalize_finding(raw) for raw in raw_findings if is_active(raw)]
