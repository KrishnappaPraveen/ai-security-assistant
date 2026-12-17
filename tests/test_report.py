"""Tests for the Markdown report and the command line.

Run them with:  pytest tests/test_report.py -v
"""

import re
from datetime import datetime, timezone
from pathlib import Path

import main
from report import escape_cell, render_finding, render_report, render_summary_table, short_name

SAMPLE = Path(__file__).parent.parent / "sample_data" / "sample_findings.json"

EXPLANATION = {
    "executive_summary": "Customer data can be read by anyone.",
    "engineer_detail": "The bucket policy allows Principal *.",
    "fix_steps": ["Remove the public statement.", "Turn on Block Public Access."],
}


def make_explained(title="Public bucket", explanation=EXPLANATION, **extra):
    finding = {
        "id": "finding-1", "title": title, "description": "", "severity": "CRITICAL",
        "types": [], "resource_type": "AwsS3Bucket",
        "resource_id": "arn:aws:s3:::acme-customer-exports", "region": "us-east-1",
        "tags": {}, "remediation": "Remove the public statement from the policy.",
        "score": 85, "reasons": ["CRITICAL severity (+50)", "exposed to the internet (+20)"],
        "explanation": explanation,
        "explanation_error": None if explanation else "ThrottlingException: slow down",
    }
    finding.update(extra)
    return finding


# --- helpers -----------------------------------------------------------

def test_short_name():
    assert short_name("arn:aws:s3:::acme-customer-exports") == "acme-customer-exports"
    assert short_name("arn:aws:ec2:us-east-1:111122223333:security-group/sg-1") == "sg-1"
    assert short_name("AKIAIOSFODNN7EXAMPLE") == "AKIAIOSFODNN7EXAMPLE"


def test_escape_cell():
    assert escape_cell("a|b\nc`d") == "a\\|b c'd"


# --- render_summary_table ----------------------------------------------

def test_table_header_and_rows():
    table = render_summary_table([make_explained("First"), make_explained("Second", score=40)])
    lines = table.split("\n")
    assert lines[0] == "| # | Score | Severity | Finding | Resource |"
    assert lines[1] == "|---|------:|----------|---------|----------|"
    assert lines[2] == "| 1 | 85 | CRITICAL | First | `acme-customer-exports` |"
    assert lines[3] == "| 2 | 40 | CRITICAL | Second | `acme-customer-exports` |"
    assert len(lines) == 4


def test_table_escapes_untrusted_text():
    row = render_summary_table([make_explained("Port 22 | 3389\nopen")]).split("\n")[2]
    assert "Port 22 \\| 3389 open" in row
    unescaped_pipes = re.findall(r"(?<!\\)\|", row)
    assert len(unescaped_pipes) == 6  # 5 columns, so the title didn't add any


def test_empty_table_has_just_the_header():
    assert len(render_summary_table([]).split("\n")) == 2


# --- render_finding: with an explanation ------------------------------

def test_section_heading_and_facts_line():
    lines = render_finding(make_explained(), 3).split("\n")
    assert lines[0] == "## 3. Public bucket"
    assert lines[1] == ""
    assert lines[2] == ("**Score:** 85/100 · **Severity:** CRITICAL · **Resource:** "
                        "`arn:aws:s3:::acme-customer-exports` (AwsS3Bucket, us-east-1)")


def test_line_breaks_in_title_cannot_start_new_markdown():
    section = render_finding(make_explained("Bad title\n# Injected heading"), 1)
    assert section.split("\n")[0] == "## 1. Bad title # Injected heading"
    assert "\n# Injected" not in section


def test_section_shows_reasons():
    section = render_finding(make_explained(), 1)
    assert "**Why it ranks here:** CRITICAL severity (+50), exposed to the internet (+20)" in section


def test_section_has_both_explanations_in_order():
    section = render_finding(make_explained(), 1)
    leadership = section.index("### For leadership\n\nCustomer data can be read by anyone.")
    engineers = section.index("### For engineers\n\nThe bucket policy allows Principal *.")
    fix = section.index("### How to fix")
    assert leadership < engineers < fix


def test_fix_steps_are_numbered():
    section = render_finding(make_explained(), 1)
    assert section.endswith("### How to fix\n\n1. Remove the public statement.\n2. Turn on Block Public Access.")


def test_resource_id_is_escaped():
    section = render_finding(make_explained(resource_id="arn:aws:s3:::odd`name"), 1)
    assert "`arn:aws:s3:::odd'name`" in section


# --- render_finding: without an explanation ---------------------------

def test_missing_explanation_shows_error_and_source_advice():
    section = render_finding(make_explained(explanation=None), 1)
    assert "### For leadership" not in section
    assert "> No AI explanation for this finding: ThrottlingException: slow down" in section
    assert section.endswith("### How to fix\n\nRemove the public statement from the policy.")


def test_missing_explanation_and_no_remediation():
    section = render_finding(make_explained(explanation=None, remediation=""), 1)
    assert section.endswith("### How to fix\n\nNo fix was suggested by the source tool.")


# --- render_report and the command line --------------------------------

def test_full_report_layout():
    when = datetime(2026, 12, 17, 18, 30, tzinfo=timezone.utc)
    report = render_report([make_explained("A"), make_explained("B")], "findings.json",
                           total_active=15, model_id="test-model", generated_at=when)
    assert report.startswith("# AWS Security Findings Report\n")
    assert "Generated 2026-12-17 18:30 UTC from `findings.json`. Showing the top 2 of 15" in report
    assert "## 1. A" in report and "## 2. B" in report
    assert report.index("## Summary") < report.index("## 1. A") < report.index("## 2. B")


def test_command_line_without_ai(tmp_path, capsys):
    output = tmp_path / "out" / "report.md"
    code = main.main([str(SAMPLE), "--no-ai", "--top", "3", "--output", str(output)])
    assert code == 0
    report = output.read_text(encoding="utf-8")
    assert "Showing the top 3 of 15 active findings" in report
    assert "## 1. S3 bucket is publicly readable through its bucket policy" in report
    assert "turned off with --no-ai" in report
    assert "Wrote" in capsys.readouterr().out


def test_command_line_bad_file(tmp_path, capsys):
    code = main.main([str(tmp_path / "missing.json"), "--no-ai"])
    assert code == 2
    assert "Could not read" in capsys.readouterr().err
