import argparse
import os
import sys
from pathlib import Path

from infraguard.report import build_markdown_report
from infraguard.scanners import run_checkov, run_conftest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="InfraGuard Terraform IaC Security Gate")
    parser.add_argument("--target", default="terraform", help="Directory containing Terraform files")
    parser.add_argument("--policy-dir", default="policies", help="Directory containing OPA Rego policies")
    parser.add_argument("--checkov-config", default=".checkov.yaml", help="Path to Checkov config file")
    parser.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY", ""), help="Optional Markdown summary file path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        checkov_findings, checkov_passed = run_checkov(args.target, args.checkov_config)
        conftest_findings, conftest_passed = run_conftest(args.target, args.policy_dir)
    except Exception as exc:
        print(f"InfraGuard error: {exc}", file=sys.stderr)
        return 2

    all_findings = conftest_findings + checkov_findings
    total_passed = checkov_passed + conftest_passed
    report = build_markdown_report(all_findings, total_passed)

    print(report)

    if args.summary_file:
        with Path(args.summary_file).open("a", encoding="utf-8") as handle:
            handle.write(report)

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
