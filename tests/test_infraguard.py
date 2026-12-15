from unittest.mock import patch

from infraguard.cli import main
from infraguard.report import build_markdown_report


def test_report_passed():
    report = build_markdown_report([], passed_count=29)
    assert "InfraGuard IaC Security Report: PASSED" in report
    assert "**Checks Passed:** 29" in report
    assert "**Total Violations:** 0" in report


def test_report_blocked_sorts_by_severity():
    findings = [
        {
            "tool": "opa-conftest",
            "rule_id": "MISSING_TAG",
            "severity": "MEDIUM",
            "compliance": "Org Governance",
            "file": "terraform/main.tf",
            "message": "Missing Owner tag",
            "remediation": "Add Owner tag",
        },
        {
            "tool": "opa-conftest",
            "rule_id": "SG_OPEN_PORT",
            "severity": "CRITICAL",
            "compliance": "CIS AWS 5.2",
            "file": "terraform/main.tf",
            "message": "Port 22 open to 0.0.0.0/0",
            "remediation": "Restrict CIDR block",
        },
        {
            "tool": "checkov",
            "rule_id": "CKV_AWS_16",
            "severity": "HIGH",
            "compliance": "CIS AWS 2.3.1",
            "file": "terraform/main.tf",
            "message": "RDS not encrypted",
            "remediation": "Enable storage_encrypted",
        },
    ]

    report = build_markdown_report(findings, passed_count=20)
    assert "InfraGuard IaC Security Report: BLOCKED" in report
    assert "CRITICAL: 1 | HIGH: 1 | MEDIUM: 1 | LOW: 0" in report
    assert report.index("SG_OPEN_PORT") < report.index("CKV_AWS_16") < report.index("MISSING_TAG")


def test_cli_exit_zero_and_writes_summary(tmp_path):
    summary = tmp_path / "summary.md"
    with patch("infraguard.cli.run_checkov", return_value=([], 23)), patch(
        "infraguard.cli.run_conftest", return_value=([], 6)
    ):
        code = main(["--summary-file", str(summary)])

    assert code == 0
    content = summary.read_text(encoding="utf-8")
    assert "PASSED" in content
    assert "**Checks Passed:** 29" in content


def test_cli_exit_one_when_violations_found(tmp_path):
    summary = tmp_path / "summary.md"
    fake_finding = [
        {
            "tool": "opa-conftest",
            "rule_id": "S3_PUBLIC_ACCESS",
            "severity": "CRITICAL",
            "compliance": "CIS AWS 2.1.5",
            "file": "terraform/bad.tf",
            "message": "Bucket is public",
            "remediation": "Add public access block",
        }
    ]
    with patch("infraguard.cli.run_checkov", return_value=([], 10)), patch(
        "infraguard.cli.run_conftest", return_value=(fake_finding, 4)
    ):
        code = main(["--summary-file", str(summary)])

    assert code == 1
    assert "BLOCKED" in summary.read_text(encoding="utf-8")


def test_cli_exit_two_on_scanner_error():
    with patch("infraguard.cli.run_checkov", side_effect=RuntimeError("checkov crashed")):
        code = main([])

    assert code == 2
