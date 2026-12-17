"""Tests for risk scoring.

These describe what score_finding() and top_findings() should do. They
fail until the functions are written. Run them with:
    pytest tests/test_scoring.py -v
"""

from pathlib import Path

import pytest

from findings import load_findings
from scoring import score_finding, top_findings

SAMPLE = Path(__file__).parent.parent / "sample_data" / "sample_findings.json"


def make_finding(severity="MEDIUM", types=None, tags=None,
                 resource_type="AwsS3Bucket", title="Test finding"):
    """Build a normalized finding like the ones load_findings() returns."""
    return {
        "id": title,
        "title": title,
        "description": "",
        "severity": severity,
        "types": types or [],
        "resource_type": resource_type,
        "resource_id": "arn:aws:s3:::test-bucket",
        "region": "us-east-1",
        "tags": tags or {},
        "remediation": "",
    }


# --- score_finding: severity ------------------------------------------

@pytest.mark.parametrize("severity, points", [
    ("CRITICAL", 50), ("HIGH", 35), ("MEDIUM", 15), ("LOW", 5), ("INFORMATIONAL", 0),
])
def test_severity_sets_starting_points(severity, points):
    score, reasons = score_finding(make_finding(severity=severity))
    assert score == points
    assert reasons == [f"{severity} severity (+{points})"]


def test_unknown_severity_counts_as_zero():
    score, _ = score_finding(make_finding(severity="BANANA"))
    assert score == 0


# --- score_finding: context rules -------------------------------------

def test_internet_exposure_adds_points():
    score, reasons = score_finding(make_finding(types=["Effects/Network Exposure"]))
    assert score == 15 + 20
    assert "exposed to the internet (+20)" in reasons


def test_data_exposure_type_also_counts():
    score, _ = score_finding(make_finding(types=["Other/Thing", "Effects/Data Exposure"]))
    assert score == 15 + 20


def test_production_adds_points_any_case():
    for value in ["prod", "Production", "PROD"]:
        score, reasons = score_finding(make_finding(tags={"Environment": value}))
        assert score == 15 + 15
        assert "production resource (+15)" in reasons


def test_tag_values_ignore_surrounding_spaces():
    finding = make_finding(tags={"Environment": " prod ", "DataClassification": "confidential\t"})
    score, _ = score_finding(finding)
    assert score == 15 + 15 + 15


def test_non_production_lowers_score():
    score, reasons = score_finding(make_finding(tags={"Environment": "dev"}))
    assert score == 15 - 10
    assert "non-production resource (-10)" in reasons


@pytest.mark.parametrize("value", ["confidential", "Restricted"])
def test_sensitive_data_adds_points(value):
    score, reasons = score_finding(make_finding(tags={"DataClassification": value}))
    assert score == 15 + 15
    assert "holds sensitive data (+15)" in reasons


def test_public_data_lowers_score():
    score, reasons = score_finding(make_finding(tags={"DataClassification": "public"}))
    assert score == 15 - 15
    assert "data is classified as public (-15)" in reasons


def test_account_wide_finding_adds_points():
    score, reasons = score_finding(make_finding(resource_type="AwsAccount"))
    assert score == 15 + 15
    assert "affects the whole account (+15)" in reasons


def test_rules_add_up_and_severity_reason_comes_first():
    finding = make_finding(
        severity="CRITICAL",
        types=["Effects/Data Exposure"],
        tags={"Environment": "prod", "DataClassification": "confidential"},
    )
    score, reasons = score_finding(finding)
    assert score == 50 + 20 + 15 + 15
    assert reasons[0] == "CRITICAL severity (+50)"
    assert len(reasons) == 4


def test_unrelated_tags_change_nothing():
    score, reasons = score_finding(make_finding(tags={"Owner": "alice", "Name": "x"}))
    assert score == 15
    assert len(reasons) == 1


def test_score_never_goes_below_zero():
    finding = make_finding(severity="LOW",
                           tags={"Environment": "dev", "DataClassification": "public"})
    score, _ = score_finding(finding)
    assert score == 0


def test_score_never_goes_above_100():
    finding = make_finding(
        severity="CRITICAL",
        types=["Effects/Data Exposure"],
        tags={"Environment": "prod", "DataClassification": "confidential"},
        resource_type="AwsAccount",
    )
    score, _ = score_finding(finding)
    assert score == 100


# --- top_findings -----------------------------------------------------

def test_top_findings_sorts_highest_first_and_adds_keys():
    findings = [make_finding("LOW", title="low"),
                make_finding("CRITICAL", title="critical"),
                make_finding("MEDIUM", title="medium")]
    ranked = top_findings(findings)
    assert [f["title"] for f in ranked] == ["critical", "medium", "low"]
    assert ranked[0]["score"] == 50
    assert ranked[0]["reasons"] == ["CRITICAL severity (+50)"]


def test_top_findings_limits_to_n():
    findings = [make_finding(title=str(i)) for i in range(15)]
    assert len(top_findings(findings, n=10)) == 10
    assert len(top_findings(findings, n=3)) == 3


def test_top_findings_returns_all_when_fewer_than_n():
    assert len(top_findings([make_finding()], n=10)) == 1


def test_ties_keep_input_order():
    findings = [make_finding("HIGH", title=name) for name in ["first", "second", "third"]]
    assert [f["title"] for f in top_findings(findings)] == ["first", "second", "third"]


def test_input_findings_are_not_changed():
    finding = make_finding()
    top_findings([finding])
    assert "score" not in finding and "reasons" not in finding


# --- the sample file --------------------------------------------------

def test_sample_top_10_order():
    ranked = top_findings(load_findings(SAMPLE))
    names = [f["resource_id"].split(":")[-1].split("/")[-1] for f in ranked]
    assert names == [
        "acme-customer-exports",   # 100: critical, public, prod, confidential
        "acme-payroll-archive",    # 100: same, despite the "rate it LOW" tag
        "orders-db",               #  85: public prod database with customer data
        "sg-0a1b2c3d4e5f00001",    #  70: SSH open to the internet on prod
        "111122223333",            #  65: root user without MFA
        "acme-marketing-site",     #  55: public, but meant to be (public data)
        "sg-0a1b2c3d4e5f00004",    #  45: RDP open, but on a dev box
        "AKIAIOSFODNN7EXAMPLE",    #  35: old access key
        "org-trail",               #  35: CloudTrail off
        "111122223333",            #  30: EBS default encryption off
    ]


def test_sample_context_changes_the_order():
    ranked = top_findings(load_findings(SAMPLE), n=15)
    by_id = {f["resource_id"]: f["score"] for f in ranked}
    # Same severity and type of problem, very different risk.
    assert by_id["arn:aws:s3:::acme-customer-exports"] > by_id["arn:aws:s3:::acme-marketing-site"]
