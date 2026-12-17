"""Ask Claude on Amazon Bedrock to explain security findings.

The ranking is already decided by scoring.py. This module only asks the
model to explain each top finding in plain language and to draft a fix,
then checks the answer before anything else uses it.

How the model call works:
  - We use the Bedrock Converse API, which works the same way for every
    model on Bedrock.
  - We give the model one "tool" (record_explanation) and force it to
    use that tool. That makes the model answer with JSON that matches
    our schema, instead of free text we'd have to parse.
  - We send one request per finding. It's easy to follow, and a problem
    with one finding can't spoil the others.

Try it against the real model (costs a fraction of a cent):
    python llm.py
"""

import json
import os
import re

# Claude Haiku 4.5 through a US cross-Region inference profile. Set the
# BEDROCK_MODEL_ID environment variable to try a different model.
MODEL_ID = os.environ.get(
    "BEDROCK_MODEL_ID", "us.anthropic.claude-haiku-4-5-20251001-v1:0"
)

TOOL_NAME = "record_explanation"

SYSTEM_PROMPT = """You are a cloud security analyst. You explain AWS security findings \
to two audiences: business leaders and the engineers who fix the problem.

For each finding you receive, call the record_explanation tool with:
- executive_summary: 2-3 sentences for a non-technical leader. Say what is at risk \
and what could realistically happen to the business. No jargon, no commands.
- engineer_detail: 3-5 sentences for the engineer. Say exactly what is misconfigured, \
why it is risky, and what to check before changing it so nothing breaks.
- fix_steps: 1-6 short steps, in order. Use AWS CLI commands where you can, with the \
resource IDs from the finding. Never include credentials or secrets.

Rules for fixes:
- Scope every fix to the resource in the finding. Don't change account-wide or \
Region-wide settings unless the finding is about that setting, because other \
resources may depend on them.
- When replacing an access rule, add the new, narrower rule before removing the \
old one, so nobody is locked out.
- Write commands for bash. Put single quotes around any argument that contains \
{, [, * or spaces.
- If a command needs a value you don't have, such as an IP range or account ID, \
use a placeholder like <ADMIN_IP_RANGE> and say what goes there.
- When you suggest checking whether something is in use, name the exact log or \
tool and any setting it needs. For example, S3 object reads appear in S3 server \
access logs, or in CloudTrail only when data events are turned on.

Rules for accuracy:
- Use only the facts in the finding. Don't mention compliance frameworks, \
regulations or other resources unless the finding does.
- Match the risk to the data. If the finding says the data is meant to be public, \
don't describe the exposure as a data leak.
- If something is unknown, say so instead of guessing."""

# The JSON schema the model's answer must follow.
EXPLANATION_TOOL = {
    "toolSpec": {
        "name": TOOL_NAME,
        "description": "Record the explanation and fix for one security finding.",
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "executive_summary": {"type": "string"},
                    "engineer_detail": {"type": "string"},
                    "fix_steps": {
                        "type": "array",
                        "description": "A JSON array with one string per step. "
                                       "Don't number the steps or wrap them in XML.",
                        "items": {"type": "string", "description": "One fix step."},
                    },
                },
                "required": ["executive_summary", "engineer_detail", "fix_steps"],
                "additionalProperties": False,
            }
        },
    }
}

# Limits for validate_explanation(). Real answers are far shorter, so
# anything past these means something went wrong.
MAX_SUMMARY_CHARS = 600
MAX_DETAIL_CHARS = 1500
MAX_STEP_CHARS = 500
MAX_FIX_STEPS = 8

# The finding fields sent to the model, in this order.
PROMPT_FIELDS = [
    "title", "severity", "score", "reasons", "resource_type",
    "resource_id", "region", "tags", "description", "remediation",
]


# --- Bedrock client ----------------------------------------------------

def make_client():
    """Return a Bedrock Runtime client, using your AWS CLI credentials."""
    import boto3  # imported here so the tests don't need boto3 installed

    return boto3.client(
        "bedrock-runtime", region_name=os.environ.get("AWS_REGION", "us-east-1")
    )


def ask_model(client, user_message):
    """Send one message to the model and return its tool input (a dict).

    Raises ValueError if the model didn't call the tool.
    """
    response = client.converse(
        modelId=MODEL_ID,
        system=[{"text": SYSTEM_PROMPT}],
        messages=[{"role": "user", "content": [{"text": user_message}]}],
        toolConfig={
            "tools": [EXPLANATION_TOOL],
            "toolChoice": {"tool": {"name": TOOL_NAME}},  # must use this tool
        },
        inferenceConfig={"maxTokens": 1024, "temperature": 0},
    )
    for block in response["output"]["message"]["content"]:
        tool_use = block.get("toolUse")
        if tool_use and tool_use.get("name") == TOOL_NAME:
            return tool_use["input"]
    raise ValueError("the model did not return an explanation")


# --- Building the prompt and checking the answer ----------------------

def build_user_message(finding):
    """Return the text sent to the model for one ranked finding.

    `finding` is a dict from scoring.top_findings(), so it has the keys
    from normalize_finding() plus "score" and "reasons".

    1. Make a new dict with only the keys in PROMPT_FIELDS, in that order.
       Use finding.get(key) so a missing key becomes None instead of
       crashing.
    2. Turn it into text with json.dumps(..., indent=2).
    3. Return this text, with your JSON where it says <JSON>:

        Explain this AWS security finding.

        <finding_data>
        <JSON>
        </finding_data>

    Why the tags around the data? They mark exactly where the finding
    starts and ends, so the model can tell our instructions apart from
    text that came from AWS, which helps guard against instructions
    hidden in finding data (prompt injection).
    """
    payload = {key: finding.get(key) for key in PROMPT_FIELDS}
    return (
        "Explain this AWS security finding.\n\n"
        "<finding_data>\n"
        f"{json.dumps(payload, indent=2)}\n"
        "</finding_data>"
    )


def _clean_text(value, label, max_chars):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    text = value.strip()
    if not text:
        raise ValueError(f"{label} must not be empty")
    if len(text) > max_chars:
        raise ValueError(f"{label} exceeds {max_chars} characters")
    return text


# Matches "1. ", "2) ", "- " or "* " at the start of a line.
_STEP_MARKER = re.compile(r"^\s*(?:\d+[.)]|[-*])\s+")
_CDATA = re.compile(r"^<!\[CDATA\[(.*)\]\]>$", re.DOTALL)


def parse_steps_text(text):
    """Turn fix steps that arrived as one string into a list of strings.

    Models sometimes put a list into a tool parameter as text instead of
    a JSON array. We've seen two forms:
        '["Step one", "Step two"]'                       (JSON in a string)
        '<![CDATA[\n1. Step one\n2. Step two\n]]>'      (a numbered list)
    This only reshapes text. It runs nothing, and validate_explanation()
    still checks every step afterwards.
    """
    text = text.strip()
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return parsed
    cdata = _CDATA.match(text)
    if cdata:
        text = cdata.group(1)
    steps = []
    for line in text.splitlines():
        line = _STEP_MARKER.sub("", line).strip()
        if line:
            steps.append(line)
    return steps


def validate_explanation(data):
    """Check the model's answer and return a clean copy.



    Never trust model output just because it came back. Raise ValueError
    (with a short message saying what's wrong) if ANY of these is true:
      - data is not a dict
      - "executive_summary" or "engineer_detail" is missing, is not a
        string, or is empty after .strip()
      - executive_summary is longer than MAX_SUMMARY_CHARS, or
        engineer_detail is longer than MAX_DETAIL_CHARS (after .strip())
      - "fix_steps" is missing or not a list
      - fix_steps has 0 items or more than MAX_FIX_STEPS items
      - any step is not a string, is empty after .strip(), or is longer
        than MAX_STEP_CHARS

    If everything is fine, return a NEW dict with exactly these three
    keys, with every string stripped:
        {"executive_summary": ..., "engineer_detail": ..., "fix_steps": [...]}
    Any other keys the model sent are dropped.
    """
    if not isinstance(data, dict):
        raise ValueError("explanation must be a dict")

    if "executive_summary" not in data:
        raise ValueError("executive_summary is missing")
    if "engineer_detail" not in data:
        raise ValueError("engineer_detail is missing")
    if "fix_steps" not in data:
        raise ValueError("fix_steps is missing")

    executive_summary = _clean_text(
        data["executive_summary"], "executive_summary", MAX_SUMMARY_CHARS
    )
    engineer_detail = _clean_text(
        data["engineer_detail"], "engineer_detail", MAX_DETAIL_CHARS
    )

    steps = data["fix_steps"]
    if isinstance(steps, str):
        # The model sometimes sends the list as text. See parse_steps_text().
        steps = parse_steps_text(steps)
    if not isinstance(steps, list):
        raise ValueError(f"fix_steps must be a list (got {type(steps).__name__})")
    if not steps or len(steps) > MAX_FIX_STEPS:
        raise ValueError(f"fix_steps must have 1 to {MAX_FIX_STEPS} items")

    fix_steps = [
        _clean_text(step, f"fix_steps[{i}]", MAX_STEP_CHARS)
        for i, step in enumerate(steps)
    ]

    return {
        "executive_summary": executive_summary,
        "engineer_detail": engineer_detail,
        "fix_steps": fix_steps,
    }


def explain_findings(findings, client):
    """Explain each finding and return new dicts with the results attached.


    For each finding, in order:
      1. Call ask_model(client, build_user_message(finding)), then pass
         the result to validate_explanation().
      2. Make a new dict: everything from the finding, plus
             "explanation":       the validated dict
             "explanation_error": None
      3. If step 1 raises ANY exception (a Bedrock error, a bad answer,
         anything), don't stop. Use
             "explanation":       None
             "explanation_error": str(the exception)
         and carry on with the next finding.

    Return the list of new dicts, in the same order. Don't change the
    finding dicts you were given.

    Catching every exception is normally a bad idea, but here one broken
    finding shouldn't lose the other nine explanations. The error message
    is kept, so the report can show what went wrong.
    """
    results = []
    for finding in findings:
        try:
            raw_explanation = ask_model(client, build_user_message(finding))
            explanation = validate_explanation(raw_explanation)
            results.append({
                **finding,
                "explanation": explanation,
                "explanation_error": None,
            })
        except Exception as exc:
            results.append({
                **finding,
                "explanation": None,
                "explanation_error": str(exc),
            })
    return results


# --- Run against the real model ----------------------------------------

if __name__ == "__main__":
    from findings import load_findings
    from scoring import top_findings

    top = top_findings(load_findings("sample_data/sample_findings.json"), n=1)
    print(f"Asking {MODEL_ID} about: {top[0]['title']}\n")
    result = explain_findings(top, make_client())[0]
    if result["explanation_error"]:
        print("Error:", result["explanation_error"])
    else:
        print(json.dumps(result["explanation"], indent=2))
