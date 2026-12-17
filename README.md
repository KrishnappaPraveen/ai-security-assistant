# AI Security Assistant

Security tools like AWS Security Hub and Prowler find hundreds of issues. This assistant decides which ones matter most, explains each one for an executive and for an engineer, and drafts the fix.

**Status:** working end to end on sample data. See the roadmap for what's next.

## How it works

1. **Load** findings in ASFF format from AWS Security Hub, Prowler, or the companion [aws-security-scanner](https://github.com/KrishnappaPraveen/aws-security-scanner) (`findings.py`).
2. **Rank** them with fixed, testable rules in Python: severity, internet exposure, production tags, data stores (`scoring.py`).
3. **Explain** the top findings with Claude on Amazon Bedrock. The model must answer through a tool with a JSON schema, and every answer is validated before it's used (`llm.py`).
4. **Report** the results as Markdown that reads well in a terminal, on GitHub, or pasted into a ticket (`report.py`).

The model explains findings but never decides their order.

## Sample output

- [`examples/sample_report.md`](examples/sample_report.md): explanations from Claude Haiku 4.5 (the default model)
- [`examples/sample_report_sonnet.md`](examples/sample_report_sonnet.md): the same findings explained by Claude Sonnet 4.6, for comparison

Both were generated from [`sample_data/sample_findings.json`](sample_data/sample_findings.json), which uses AWS's documented example account and key IDs.

## Run it

Requires Python 3.10+.

```bash
pip install -r requirements.txt

# Rank and explain the top 10 findings (needs AWS credentials and Bedrock model access)
python main.py sample_data/sample_findings.json

# Choose how many to explain and where to write the report
python main.py findings.json --top 5 --output reports/today.md

# Rank only, with no Bedrock call and no cost
python main.py sample_data/sample_findings.json --no-ai
```

To get real findings, export them with `aws securityhub get-findings` or run Prowler with `--output-formats json-asff`.

Bedrock calls use your AWS CLI credentials and the `AWS_REGION` environment variable (default `us-east-1`). Set `BEDROCK_MODEL_ID` to try a different model. If Bedrock can't be reached, the report is still written, using each tool's own remediation advice.

Reports go to `reports/`, which is git-ignored because reports from real accounts can contain account IDs and resource names.

## How findings are ranked

Each finding starts with points for its severity. Context about the resource then moves the score up or down, and the final score is kept between 0 and 100. Every rule that matches adds a short reason, so the report shows why each finding ranks where it does.

| Rule | Points |
|---|---|
| Severity: CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL | 50 / 35 / 15 / 5 / 0 |
| Reachable from the internet (ASFF type `Effects/Data Exposure` or `Effects/Network Exposure`) | +20 |
| Tag `Environment` is `prod` or `production` | +15 |
| Tag `Environment` is `dev`, `development`, `test` or `staging` | -10 |
| Tag `DataClassification` is `confidential` or `restricted` | +15 |
| Tag `DataClassification` is `public` | -15 |
| The finding affects the whole account (`AwsAccount`) | +15 |

Tag values are compared without regard to case or surrounding spaces. The point values are constants at the top of `scoring.py`.

For example, two buckets in the sample data are both publicly readable. `acme-customer-exports` (production, confidential data) scores 100, while `acme-marketing-site` (production, data meant to be public) scores 55.

## Treating finding data as untrusted

Tags, resource names and descriptions come from the scanned account, so anyone who can tag a resource controls part of the input. The sample data includes a tag that tries to give the model instructions. Two things limit what such text can do:

- The ranking is plain Python, so text in a finding can't change the order.
- Finding data is sent to the model inside `<finding_data>` tags, separate from the instructions, and the model's answer must match the schema before it's used.

## Run the tests

```bash
pip install -r requirements-dev.txt
pytest -v
```

The tests don't call Bedrock or need AWS credentials. They run on every push with GitHub Actions.

## How I built this

I built this with [Claude](https://claude.com) as an AI pair programmer. I chose the problem from my experience running security reviews as an AWS Technical Account Manager, set the ranking rules, wrote the core logic, and tested it against sample data with known answers. I reviewed every line and can explain the design trade-offs.

## Roadmap

1. Harden the prompt further against instructions hidden in finding data, with tests that try to break it
2. Read findings straight from Security Hub with boto3
3. HTML report
