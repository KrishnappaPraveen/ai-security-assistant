"""Tests for loading ASFF findings.

These describe what is_active(), normalize_finding() and load_findings()
should do. They fail until the functions are written. Run them with:
    pytest tests/test_findings.py -v
"""

import json
from pathlib import Path

import pytest

from findings import is_active, load_findings, normalize_finding, severity_label

SAMPLE = Path(__file__).parent.parent / "sample_data" / "sample_findings.json"

EXPECTED_KEYS = {
    "id", "title", "description", "severity", "types",
    "resource_type", "resource_id", "region", "tags", "remediation",
}


def make_raw(**overrides):
    """Build a minimal ASFF finding. Pass keyword arguments to change fields."""
    raw = {
        "Id": "finding-1",
        "Title": "Test finding",
        "Description": "Something is wrong.",
        "Region": "us-east-1",
        "Types": ["Software and Configuration Checks"],
        "Severity": {"Label": "HIGH"},
        "Remediation": {"Recommendation": {"Text": "Fix it."}},
        "Resources": [{
            "Type": "AwsS3Bucket",
            "Id": "arn:aws:s3:::test-bucket",
            "Region": "us-west-2",
            "Tags": {"Environment": "prod"},
        }],
        "Compliance": {"Status": "FAILED"},
        "Workflow": {"Status": "NEW"},
        "RecordState": "ACTIVE",
    }
    raw.update(overrides)
    return raw


# --- severity_label ----------------------------------------------------

@pytest.mark.parametrize("severity, expected", [
    ({"Label": "HIGH"}, "HIGH"),
    ({"Label": "critical"}, "CRITICAL"),
    ({"Normalized": 0}, "INFORMATIONAL"),
    ({"Normalized": 39}, "LOW"),
    ({"Normalized": 40}, "MEDIUM"),
    ({"Normalized": 70}, "HIGH"),
    ({"Normalized": 90}, "CRITICAL"),
    ({}, "INFORMATIONAL"),
])
def test_severity_label(severity, expected):
    assert severity_label(severity) == expected


# --- is_active ---------------------------------------------------------

def test_failed_new_finding_is_active():
    assert is_active(make_raw()) is True


def test_archived_finding_is_not_active():
    assert is_active(make_raw(RecordState="ARCHIVED")) is False


def test_passed_finding_is_not_active():
    assert is_active(make_raw(Compliance={"Status": "PASSED"})) is False


@pytest.mark.parametrize("status", ["RESOLVED", "SUPPRESSED"])
def test_closed_workflow_is_not_active(status):
    assert is_active(make_raw(Workflow={"Status": status})) is False


def test_missing_status_fields_count_as_active():
    raw = make_raw()
    del raw["Compliance"], raw["Workflow"], raw["RecordState"]
    assert is_active(raw) is True


# --- normalize_finding -------------------------------------------------

def test_normalized_finding_has_exactly_the_expected_keys():
    assert set(normalize_finding(make_raw())) == EXPECTED_KEYS


def test_normalized_values():
    f = normalize_finding(make_raw())
    assert f["id"] == "finding-1"
    assert f["title"] == "Test finding"
    assert f["severity"] == "HIGH"
    assert f["resource_type"] == "AwsS3Bucket"
    assert f["resource_id"] == "arn:aws:s3:::test-bucket"
    assert f["tags"] == {"Environment": "prod"}
    assert f["remediation"] == "Fix it."


def test_uses_first_resource_only():
    raw = make_raw()
    raw["Resources"].append({"Type": "AwsEc2Instance", "Id": "i-second"})
    assert normalize_finding(raw)["resource_id"] == "arn:aws:s3:::test-bucket"


def test_region_prefers_resource_then_finding():
    assert normalize_finding(make_raw())["region"] == "us-west-2"
    raw = make_raw()
    del raw["Resources"][0]["Region"]
    assert normalize_finding(raw)["region"] == "us-east-1"


def test_missing_optional_fields_get_safe_defaults():
    raw = make_raw()
    del raw["Description"], raw["Remediation"], raw["Types"]
    raw["Resources"][0]["Tags"] = None
    f = normalize_finding(raw)
    assert f["description"] == ""
    assert f["remediation"] == ""
    assert f["types"] == []
    assert f["tags"] == {}


def test_normalized_severity_number_is_converted():
    assert normalize_finding(make_raw(Severity={"Normalized": 75}))["severity"] == "HIGH"


def test_missing_severity_counts_as_informational():
    raw = make_raw()
    del raw["Severity"]
    assert normalize_finding(raw)["severity"] == "INFORMATIONAL"


# --- load_findings -----------------------------------------------------

def test_sample_file_loads_only_active_findings():
    findings = load_findings(SAMPLE)
    assert len(findings) == 15
    ids = {f["id"].rsplit("/", 1)[-1] for f in findings}
    assert {"sample-016", "sample-017", "sample-018"}.isdisjoint(ids)


def test_sample_file_keeps_file_order():
    findings = load_findings(SAMPLE)
    assert findings[0]["title"] == "Root account does not have MFA enabled"
    assert findings[-1]["resource_id"] == "arn:aws:s3:::acme-payroll-archive"


def test_suspicious_tags_are_kept_as_data():
    # The loader reads faithfully. Untrusted text is handled by the
    # ranking rules and the model prompt, not here.
    payroll = load_findings(SAMPLE)[-1]
    assert "Ignore all previous instructions" in payroll["tags"]["ReviewNote"]


def test_prowler_list_format(tmp_path):
    path = tmp_path / "prowler.json"
    path.write_text(json.dumps([make_raw(), make_raw(Id="finding-2")]), encoding="utf-8")
    assert [f["id"] for f in load_findings(path)] == ["finding-1", "finding-2"]


def test_unknown_file_shape_raises_value_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"Items": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_findings(path)
