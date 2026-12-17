"""Turn ranked, explained findings into a Markdown report.

The report has three parts:
  1. A short header: when it was made, from which file, and a reminder
     that the AI-drafted fixes need human review.
  2. A summary table of the top findings.
  3. One section per finding: why it ranks where it does, an
     explanation for leadership, one for engineers, and the fix steps.

Markdown is plain text, so the report reads fine in a terminal, renders
nicely on GitHub, and can be pasted into a ticket or an email.
"""

from datetime import datetime, timezone


# --- Helpers -----------------------------------------------------------

def short_name(resource_id):
    """Return the readable end of a resource ID.

    "arn:aws:s3:::acme-customer-exports"                    -> "acme-customer-exports"
    "arn:aws:ec2:us-east-1:111122223333:security-group/sg-1" -> "sg-1"
    "AKIAIOSFODNN7EXAMPLE"                                   -> "AKIAIOSFODNN7EXAMPLE"
    """
    return str(resource_id).split(":")[-1].split("/")[-1]


def escape_cell(text):
    """Make text safe to put inside one Markdown table cell.

    A "|" would end the cell early, a line break would end the row, and a
    backtick would break the code formatting we use for resource names.
    Finding data comes from outside, so we can't assume it's tidy.
    """
    text = str(text).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "'")


def render_report(findings, source_name, total_active, model_id, generated_at=None):
    """Return the whole report as one Markdown string.

    findings      ranked findings from llm.explain_findings() (or with
                  explanation None, if the AI step was skipped)
    source_name   the findings file name, shown in the header
    total_active  how many active findings there were before taking the top N
    model_id      the Bedrock model that wrote the explanations
    generated_at  a datetime; defaults to now (UTC)
    """
    generated_at = generated_at or datetime.now(timezone.utc)
    header = [
        "# AWS Security Findings Report",
        "",
        f"Generated {generated_at:%Y-%m-%d %H:%M} UTC from `{escape_cell(source_name)}`. "
        f"Showing the top {len(findings)} of {total_active} active findings.",
        "",
        "> **How to read this report.** Findings are ranked by fixed, documented rules, "
        "not by AI. The explanations and fix steps were drafted by "
        f"`{model_id}` on Amazon Bedrock. Review every command before you run it.",
        "",
        "## Summary",
        "",
        render_summary_table(findings),
    ]
    sections = [render_finding(f, rank) for rank, f in enumerate(findings, start=1)]
    return "\n".join(header) + "\n\n---\n\n" + "\n\n---\n\n".join(sections) + "\n"


# --- Report sections --------------------------------------------------

def render_summary_table(findings):
    """Return a Markdown table with one row per finding, in order.


    The table looks exactly like this (lines joined with "\\n", no line
    break after the last row):

        | # | Score | Severity | Finding | Resource |
        |---|------:|----------|---------|----------|
        | 1 | 100 | CRITICAL | S3 bucket is publicly readable through its bucket policy | `acme-customer-exports` |
        | 2 | 100 | CRITICAL | S3 bucket is publicly readable through its ACL | `acme-payroll-archive` |

    - "#" counts from 1.
    - Pass the title through escape_cell().
    - The resource column is short_name(resource_id), passed through
      escape_cell(), inside backticks.
    """
    lines = [
        "| # | Score | Severity | Finding | Resource |",
        "|---|------:|----------|---------|----------|",
    ]
    for rank, finding in enumerate(findings, start=1):
        title = escape_cell(finding["title"])
        resource = escape_cell(short_name(finding["resource_id"]))
        lines.append(
            f"| {rank} | {finding['score']} | {finding['severity']} | {title} | `{resource}` |"
        )
    return "\n".join(lines)


def render_finding(finding, rank):
    """Return the Markdown section for one finding.


    Build a list of lines and return "\\n".join(lines). With an
    explanation, the section looks exactly like this:

        ## 1. S3 bucket is publicly readable through its bucket policy

        **Score:** 100/100 · **Severity:** CRITICAL · **Resource:** `arn:aws:s3:::acme-customer-exports` (AwsS3Bucket, us-east-1)

        **Why it ranks here:** CRITICAL severity (+50), exposed to the internet (+20)

        ### For leadership

        <executive_summary>

        ### For engineers

        <engineer_detail>

        ### How to fix

        1. <first fix step>
        2. <second fix step>

    The reasons are joined with ", ". The resource ID goes through
    escape_cell() before it goes inside the backticks.

    If finding["explanation"] is None (the AI step failed or was
    skipped), replace everything from "### For leadership" down with:

        > No AI explanation for this finding: <explanation_error>

        ### How to fix

        <finding["remediation"], or "No fix was suggested by the source tool." if it's empty>

    That way the report still shows the source tool's own advice.
    """
    resource_id = escape_cell(finding["resource_id"])
    reasons = ", ".join(finding.get("reasons") or [])

    lines = [
        # Collapse line breaks so a title can't end the heading and start
        # new Markdown of its own.
        f"## {rank}. {' '.join(str(finding['title']).split())}",
        "",
        f"**Score:** {finding['score']}/100 · **Severity:** {finding['severity']} "
        f"· **Resource:** `{resource_id}` ({finding['resource_type']}, {finding['region']})",
        "",
        f"**Why it ranks here:** {reasons}",
        "",
    ]

    explanation = finding.get("explanation")
    if explanation is None:
        error = finding.get("explanation_error") or "skipped"
        remediation = (
            (finding.get("remediation") or "").strip()
            or "No fix was suggested by the source tool."
        )
        lines.extend([
            f"> No AI explanation for this finding: {error}",
            "",
            "### How to fix",
            "",
            remediation,
        ])
    else:
        lines.extend([
            "### For leadership",
            "",
            explanation["executive_summary"],
            "",
            "### For engineers",
            "",
            explanation["engineer_detail"],
            "",
            "### How to fix",
            "",
        ])
        for i, step in enumerate(explanation["fix_steps"], start=1):
            lines.append(f"{i}. {step}")

    return "\n".join(lines)
