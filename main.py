"""AI security assistant: rank AWS security findings and explain the top ones.

Usage:
    python main.py sample_data/sample_findings.json
    python main.py findings.json --top 5 --output reports/today.md
    python main.py findings.json --no-ai          # skip Bedrock, no cost

The input is an ASFF file from AWS Security Hub (aws securityhub
get-findings) or Prowler (--output-formats json-asff).
"""

import argparse
import sys
from pathlib import Path

import llm
from findings import load_findings
from report import render_report
from scoring import top_findings


def skip_ai(findings, reason="AI explanations were turned off with --no-ai."):
    """Attach an empty explanation to each finding, without calling Bedrock."""
    return [{**f, "explanation": None, "explanation_error": reason} for f in findings]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Rank AWS security findings and explain the top ones."
    )
    parser.add_argument("findings_file", help="ASFF findings file (JSON)")
    parser.add_argument("--top", type=int, default=10,
                        help="how many findings to explain (default: 10)")
    parser.add_argument("--output", default="reports/report.md",
                        help="where to write the report (default: reports/report.md)")
    parser.add_argument("--no-ai", action="store_true",
                        help="skip the Bedrock call and use the source tool's own advice")
    args = parser.parse_args(argv)

    if not 1 <= args.top <= 50:
        parser.error("--top must be between 1 and 50")

    try:
        active = load_findings(args.findings_file)
    except (OSError, ValueError) as exc:
        print(f"Could not read {args.findings_file}: {exc}", file=sys.stderr)
        return 2

    ranked = top_findings(active, n=args.top)
    if args.no_ai:
        explained = skip_ai(ranked)
    else:
        print(f"Explaining {len(ranked)} findings with {llm.MODEL_ID}...")
        try:
            explained = explain_with_progress(ranked)
        except Exception as exc:  # e.g. no AWS credentials, so no client at all
            print(f"Could not connect to Bedrock: {exc}", file=sys.stderr)
            explained = skip_ai(ranked, reason=f"could not connect to Bedrock ({exc})")

    markdown = render_report(
        explained,
        source_name=Path(args.findings_file).name,
        total_active=len(active),
        model_id=llm.MODEL_ID,
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(markdown, encoding="utf-8")

    failed = sum(1 for f in explained if f["explanation"] is None)
    print(f"Wrote {output} ({len(explained)} findings, {failed} without an AI explanation).")
    return 0


def explain_with_progress(ranked):
    """Explain findings one at a time, printing a line for each."""
    client = llm.make_client()
    explained = []
    for rank, finding in enumerate(ranked, start=1):
        result = llm.explain_findings([finding], client)[0]
        status = "ok" if result["explanation"] else f"failed: {result['explanation_error']}"
        print(f"  {rank:>2}. {finding['title'][:60]} ... {status}")
        explained.append(result)
    return explained


if __name__ == "__main__":
    sys.exit(main())
