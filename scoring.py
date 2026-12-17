"""Rank findings by real-world risk, using fixed rules.

Security tools label every finding with a severity, but severity alone
doesn't say what to fix first. A HIGH finding on a test server matters
less than a HIGH finding on a production database full of customer data.
This module adds context to the severity and turns it into a score from
0 to 100, with a plain-English reason for every point added or taken away.

Why rules and not the AI? The score decides what the report puts first.
Keeping it in plain Python means it is predictable, testable, and can't
be talked out of anything by text hidden in a finding.
The AI only explains the findings these rules have already picked.
"""

# Starting points for each severity label.
SEVERITY_POINTS = {
    "CRITICAL": 50,
    "HIGH": 35,
    "MEDIUM": 15,
    "LOW": 5,
    "INFORMATIONAL": 0,
}

# ASFF "Types" that mean the resource can be reached from the internet.
EXPOSURE_TYPES = {"Effects/Data Exposure", "Effects/Network Exposure"}

# Tag values. Compare them in lower case, so "Prod" and "PROD" both count.
PRODUCTION_ENVIRONMENTS = {"prod", "production"}
NON_PRODUCTION_ENVIRONMENTS = {"dev", "development", "test", "staging"}
SENSITIVE_CLASSIFICATIONS = {"confidential", "restricted"}

# Points for each context rule (negative numbers lower the score).
EXPOSED_POINTS = 20
PRODUCTION_POINTS = 15
NON_PRODUCTION_POINTS = -10
SENSITIVE_DATA_POINTS = 15
PUBLIC_DATA_POINTS = -15
ACCOUNT_WIDE_POINTS = 15


def score_finding(finding):
    """Return (score, reasons) for one normalized finding."""
    severity = finding.get("severity", "")
    base_points = SEVERITY_POINTS.get(severity, 0)
    score = base_points
    reasons = [f"{severity} severity (+{base_points})"]

    if any(t in EXPOSURE_TYPES for t in finding.get("types") or []):
        score += EXPOSED_POINTS
        reasons.append(f"exposed to the internet (+{EXPOSED_POINTS})")

    tags = finding.get("tags") or {}

    env_value = tags.get("Environment")
    env = env_value.strip().lower() if isinstance(env_value, str) else ""
    if env in PRODUCTION_ENVIRONMENTS:
        score += PRODUCTION_POINTS
        reasons.append(f"production resource (+{PRODUCTION_POINTS})")
    elif env in NON_PRODUCTION_ENVIRONMENTS:
        score += NON_PRODUCTION_POINTS
        reasons.append(f"non-production resource ({NON_PRODUCTION_POINTS})")

    class_value = tags.get("DataClassification")
    data_class = class_value.strip().lower() if isinstance(class_value, str) else ""
    if data_class in SENSITIVE_CLASSIFICATIONS:
        score += SENSITIVE_DATA_POINTS
        reasons.append(f"holds sensitive data (+{SENSITIVE_DATA_POINTS})")
    elif data_class == "public":
        score += PUBLIC_DATA_POINTS
        reasons.append(f"data is classified as public ({PUBLIC_DATA_POINTS})")

    if finding.get("resource_type") == "AwsAccount":
        score += ACCOUNT_WIDE_POINTS
        reasons.append(f"affects the whole account (+{ACCOUNT_WIDE_POINTS})")

    score = max(0, min(100, score))
    return score, reasons


def top_findings(findings, n=10):
    """Return the n highest-scoring findings, highest first."""
    scored = []
    for finding in findings:
        score, reasons = score_finding(finding)
        scored.append({**finding, "score": score, "reasons": reasons})

    ranked = sorted(scored, key=lambda item: item["score"], reverse=True)
    return ranked[:n]