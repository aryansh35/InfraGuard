# InfraGuard

[![InfraGuard CI](https://github.com/aryansh35/infraguard/actions/workflows/ci.yml/badge.svg)](https://github.com/aryansh35/infraguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-blue)
![Docker](https://img.shields.io/badge/docker-multi--stage-2496ED)
![Checkov](https://img.shields.io/badge/scanner-checkov%203.4.15-red)
![OPA Conftest](https://img.shields.io/badge/policy-OPA%20Conftest%200.71.1-7D9199)

**InfraGuard** is an automated Infrastructure-as-Code (IaC) security gate for Terraform. It combines **Checkov** (CIS AWS Benchmarks) and **Open Policy Agent / Conftest** (custom Rego policies) inside a multi-stage Docker container to detect and block cloud misconfigurations in GitHub Actions before deployment.

## Architecture

```text
Terraform Blueprints (*.tf)
       |
       +---> Checkov (.checkov.yaml) ----------> CIS AWS Benchmark Static Analysis
       |
       +---> OPA / Conftest (policies/*.rego) -> Custom Org Security Policies
       |
       v
InfraGuard Python Gate (infraguard/cli.py)
       |-- Exit 0 --> Checks pass; PR eligible to merge
       |-- Exit 1 --> PR blocked + Markdown remediation report in $GITHUB_STEP_SUMMARY
       |-- Exit 2 --> Scanner or configuration error
```

## Security Controls Enforced

| Rule ID | Scanner | Severity | Compliance | What It Blocks |
| :--- | :--- | :--- | :--- | :--- |
| `SG_OPEN_PORT` | OPA (Rego) | CRITICAL | CIS AWS 5.2 | Security groups exposing ports `0, 22, 3389, 5432, 3306` to `0.0.0.0/0` or `::/0` |
| `S3_PUBLIC_ACCESS` | OPA (Rego) | CRITICAL | CIS AWS 2.1.5 | S3 buckets missing full `aws_s3_bucket_public_access_block` |
| `RDS_PUBLIC` | OPA (Rego) | CRITICAL | CIS AWS 2.3.2 | RDS instances with `publicly_accessible = true` |
| `RDS_UNENCRYPTED` | OPA (Rego) | HIGH | CIS AWS 2.3.1 | RDS instances without `storage_encrypted = true` |
| `S3_UNENCRYPTED` | OPA (Rego) | HIGH | CIS AWS 2.1.1 | S3 buckets without server-side encryption configuration |
| `MISSING_TAG` | OPA (Rego) | MEDIUM | Org Governance | AWS resources missing `Owner` or `Environment` tags |
| `CKV_AWS_*` | Checkov | HIGH / CRITICAL | CIS AWS Benchmarks | Broad AWS Terraform security misconfigurations |

## Project Structure

```text
infraguard/
├── .github/workflows/ci.yml      # Runs Python + Rego unit tests, then containerized IaC scan
├── infraguard/
│   ├── __init__.py
│   ├── scanners.py               # Executes Checkov & Conftest and normalizes JSON findings
│   ├── report.py                 # Generates severity-sorted Markdown remediation reports
│   └── cli.py                    # CLI entrypoint with deterministic exit codes (0, 1, 2)
├── policies/
│   ├── aws_security.rego         # Custom OPA Rego security policies
│   └── aws_security_test.rego    # Conftest unit tests for Rego rules
├── terraform/
│   └── main.tf                   # Compliant AWS baseline (S3, Security Group, RDS)
├── tests/
│   └── test_infraguard.py        # Pytest suite for report generation and CLI exit codes
├── .checkov.yaml                 # Checkov scan configuration
├── .dockerignore                 # Docker build exclusions
├── Dockerfile                    # Multi-stage container bundling Conftest + Checkov
├── pytest.ini                    # Pytest path configuration
└── requirements.txt              # Python dependencies
```

## Local Usage

```bash
# Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Run Python unit tests and Rego policy verification
pytest -v
conftest verify -p policies

# Run full InfraGuard scan locally
python -m infraguard.cli --target terraform --policy-dir policies --checkov-config .checkov.yaml
```

## Docker Usage

```bash
docker build -t infraguard .
docker run --rm -v "$(pwd):/workspace" infraguard --target terraform --policy-dir policies --checkov-config .checkov.yaml
```

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All Checkov and OPA Rego checks passed |
| `1` | One or more security or compliance violations detected (PR blocked) |
| `2` | Scanner execution or configuration error |