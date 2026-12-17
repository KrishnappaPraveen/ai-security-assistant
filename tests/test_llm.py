"""Tests for the AI layer.

These never call AWS. FakeClient stands in for the Bedrock client and
returns answers we choose, so the tests are free, fast, and always give
the same result. Run them with:
    pytest tests/test_llm.py -v
"""

import json
import re

import pytest

import llm
from llm import (
    MAX_FIX_STEPS, MAX_STEP_CHARS, MAX_SUMMARY_CHARS, PROMPT_FIELDS, TOOL_NAME,
    ask_model, build_user_message, explain_findings, validate_explanation,
)

GOOD_ANSWER = {
    "executive_summary": "Customer data in this storage bucket can be read by anyone on the internet.",
    "engineer_detail": "The bucket policy grants s3:GetObject to Principal *. Check who uses the bucket before removing it.",
    "fix_steps": ["aws s3api delete-bucket-policy --bucket acme-customer-exports"],
}


class FakeClient:
    """Pretends to be boto3's bedrock-runtime client."""

    def __init__(self, answers):
        # Each item is a dict (returned as the tool input), an Exception
        # (raised), or None (a reply with no tool call).
        self.answers = list(answers)
        self.calls = []

    def converse(self, **kwargs):
        self.calls.append(kwargs)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        content = [{"text": "Here you go."}]
        if answer is not None:
            content.append({"toolUse": {"toolUseId": "t1", "name": TOOL_NAME, "input": answer}})
        return {"output": {"message": {"role": "assistant", "content": content}},
                "stopReason": "tool_use"}


def make_ranked(title="Public bucket", **extra):
    finding = {
        "id": "finding-1", "title": title, "description": "Bucket is public.",
        "severity": "CRITICAL", "types": ["Effects/Data Exposure"],
        "resource_type": "AwsS3Bucket", "resource_id": "arn:aws:s3:::acme-customer-exports",
        "region": "us-east-1", "tags": {"Environment": "prod"},
        "remediation": "Remove the public statement.",
        "score": 85, "reasons": ["CRITICAL severity (+50)", "exposed to the internet (+20)"],
    }
    finding.update(extra)
    return finding


def data_in_message(message):
    """Pull the JSON out from between the <finding_data> tags."""
    match = re.search(r"<finding_data>\n(.*)\n</finding_data>", message, re.DOTALL)
    assert match, "message should wrap the data in <finding_data> tags"
    return json.loads(match.group(1))


# --- ask_model ---------------------------------------------------------

def test_ask_model_forces_the_tool_and_sends_the_system_prompt():
    client = FakeClient([GOOD_ANSWER])
    assert ask_model(client, "hello") == GOOD_ANSWER
    call = client.calls[0]
    assert call["modelId"] == llm.MODEL_ID
    assert call["toolConfig"]["toolChoice"] == {"tool": {"name": TOOL_NAME}}
    assert call["system"][0]["text"] == llm.SYSTEM_PROMPT
    assert call["messages"][0]["content"][0]["text"] == "hello"


@pytest.mark.parametrize("rule", [
    "Scope every fix to the resource in the finding",
    "add the new, narrower rule before removing the old one",
    "Write commands for bash",
    "CloudTrail only when data events are turned on",
    "Use only the facts in the finding",
])
def test_system_prompt_keeps_its_safety_rules(rule):
    # These rules came from reviewing a real report. If one is removed,
    # this test fails so the change is a conscious decision.
    assert rule in llm.SYSTEM_PROMPT


def test_ask_model_without_tool_call_raises():
    with pytest.raises(ValueError):
        ask_model(FakeClient([None]), "hello")


# --- build_user_message ----------------------------------------------

def test_message_starts_with_the_instruction():
    assert build_user_message(make_ranked()).startswith("Explain this AWS security finding.")


def test_message_wraps_data_in_tags():
    message = build_user_message(make_ranked())
    assert message.rstrip().endswith("</finding_data>")
    assert data_in_message(message)["title"] == "Public bucket"


def test_message_contains_only_prompt_fields_in_order():
    data = data_in_message(build_user_message(make_ranked()))
    assert list(data) == PROMPT_FIELDS
    assert data["score"] == 85
    assert data["tags"] == {"Environment": "prod"}


def test_message_leaves_out_other_fields():
    data = data_in_message(build_user_message(make_ranked(internal_note="do not send")))
    assert "internal_note" not in data and "id" not in data


def test_missing_field_becomes_null():
    finding = make_ranked()
    del finding["remediation"]
    assert data_in_message(build_user_message(finding))["remediation"] is None


# --- validate_explanation --------------------------------------------

def test_good_answer_passes():
    assert validate_explanation(GOOD_ANSWER) == GOOD_ANSWER


def test_strings_are_stripped_and_extra_keys_dropped():
    messy = {
        "executive_summary": "  Summary.  ",
        "engineer_detail": "\nDetail.\n",
        "fix_steps": [" step one "],
        "confidence": "high",
    }
    assert validate_explanation(messy) == {
        "executive_summary": "Summary.",
        "engineer_detail": "Detail.",
        "fix_steps": ["step one"],
    }


def test_result_is_a_new_dict():
    answer = dict(GOOD_ANSWER)
    assert validate_explanation(answer) is not answer


@pytest.mark.parametrize("bad", [
    "not a dict",
    {"engineer_detail": "x", "fix_steps": ["x"]},                          # missing summary
    {"executive_summary": "x", "fix_steps": ["x"]},                        # missing detail
    {"executive_summary": "x", "engineer_detail": "x"},                    # missing steps
    {"executive_summary": 42, "engineer_detail": "x", "fix_steps": ["x"]},  # not a string
    {"executive_summary": "   ", "engineer_detail": "x", "fix_steps": ["x"]},  # empty
    {"executive_summary": "x", "engineer_detail": "x", "fix_steps": {"a": 1}},  # steps not a list
    {"executive_summary": "x", "engineer_detail": "x", "fix_steps": []},   # no steps
    {"executive_summary": "x", "engineer_detail": "x", "fix_steps": ["x", 7]},   # step not a string
    {"executive_summary": "x", "engineer_detail": "x", "fix_steps": ["x", " "]},  # empty step
])
def test_bad_answers_raise_value_error(bad):
    with pytest.raises(ValueError):
        validate_explanation(bad)


def test_fix_steps_sent_as_a_json_string_are_accepted():
    answer = dict(GOOD_ANSWER, fix_steps='["Step one.", "  Step two.  "]')
    assert validate_explanation(answer)["fix_steps"] == ["Step one.", "Step two."]


@pytest.mark.parametrize("steps, type_name", [
    ({"step": "one"}, "dict"),
    (42, "int"),
])
def test_fix_steps_error_says_what_came_back(steps, type_name):
    with pytest.raises(ValueError, match=f"got {type_name}"):
        validate_explanation(dict(GOOD_ANSWER, fix_steps=steps))


# This is the exact value Claude Haiku 4.5 returned for the root MFA finding.
CDATA_STEPS = (
    "\n<![CDATA[\n1. Sign in to the AWS Management Console as the root user.\n"
    "2. Open Security credentials.\n3. Choose Assign MFA device.\n]]>\n"
)


def test_fix_steps_sent_as_a_cdata_numbered_list_are_accepted():
    answer = dict(GOOD_ANSWER, fix_steps=CDATA_STEPS)
    assert validate_explanation(answer)["fix_steps"] == [
        "Sign in to the AWS Management Console as the root user.",
        "Open Security credentials.",
        "Choose Assign MFA device.",
    ]


@pytest.mark.parametrize("text, expected", [
    ("1. First\n2) Second\n\n3. Third", ["First", "Second", "Third"]),
    ("- First\n* Second", ["First", "Second"]),
    ("Run aws s3 ls. Then check 2. items", ["Run aws s3 ls. Then check 2. items"]),
    ('["a", "b"]', ["a", "b"]),
    ("[not json", ["[not json"]),
])
def test_parse_steps_text(text, expected):
    assert llm.parse_steps_text(text) == expected


def test_fix_steps_string_with_no_steps_raises():
    with pytest.raises(ValueError):
        validate_explanation(dict(GOOD_ANSWER, fix_steps="  \n  "))


def test_steps_from_text_are_still_checked():
    too_long = "1. " + "x" * (MAX_STEP_CHARS + 1)
    with pytest.raises(ValueError):
        validate_explanation(dict(GOOD_ANSWER, fix_steps=too_long))


def test_too_long_summary_raises():
    answer = dict(GOOD_ANSWER, executive_summary="x" * (MAX_SUMMARY_CHARS + 1))
    with pytest.raises(ValueError):
        validate_explanation(answer)


def test_summary_at_the_limit_passes():
    answer = dict(GOOD_ANSWER, executive_summary="x" * MAX_SUMMARY_CHARS)
    validate_explanation(answer)


def test_too_long_detail_raises():
    answer = dict(GOOD_ANSWER, engineer_detail="x" * (llm.MAX_DETAIL_CHARS + 1))
    with pytest.raises(ValueError):
        validate_explanation(answer)


def test_too_many_steps_raises():
    answer = dict(GOOD_ANSWER, fix_steps=["step"] * (MAX_FIX_STEPS + 1))
    with pytest.raises(ValueError):
        validate_explanation(answer)


def test_too_long_step_raises():
    answer = dict(GOOD_ANSWER, fix_steps=["x" * (MAX_STEP_CHARS + 1)])
    with pytest.raises(ValueError):
        validate_explanation(answer)


# --- explain_findings -------------------------------------------------

def test_explanations_are_attached():
    results = explain_findings([make_ranked()], FakeClient([GOOD_ANSWER]))
    assert results[0]["explanation"] == GOOD_ANSWER
    assert results[0]["explanation_error"] is None
    assert results[0]["score"] == 85  # the original keys are still there


def test_one_request_per_finding_in_order():
    client = FakeClient([GOOD_ANSWER, GOOD_ANSWER])
    results = explain_findings([make_ranked("first"), make_ranked("second")], client)
    assert [r["title"] for r in results] == ["first", "second"]
    assert len(client.calls) == 2
    assert "first" in client.calls[0]["messages"][0]["content"][0]["text"]


def test_bad_answer_is_recorded_and_the_rest_continue():
    client = FakeClient([{"executive_summary": "only this"}, GOOD_ANSWER])
    results = explain_findings([make_ranked("broken"), make_ranked("fine")], client)
    assert results[0]["explanation"] is None
    assert results[0]["explanation_error"]
    assert results[1]["explanation"] == GOOD_ANSWER


def test_bedrock_error_is_recorded_and_the_rest_continue():
    client = FakeClient([RuntimeError("ThrottlingException: slow down"), GOOD_ANSWER])
    results = explain_findings([make_ranked("a"), make_ranked("b")], client)
    assert "ThrottlingException" in results[0]["explanation_error"]
    assert results[1]["explanation"] == GOOD_ANSWER


def test_input_findings_are_not_changed():
    finding = make_ranked()
    explain_findings([finding], FakeClient([GOOD_ANSWER]))
    assert "explanation" not in finding and "explanation_error" not in finding
