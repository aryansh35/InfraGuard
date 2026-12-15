import json
import shutil
import subprocess
import tempfile
from pathlib import Path

REGO_METADATA = {
    "SG_OPEN_PORT": {
        "severity": "CRITICAL",
        "compliance": "CIS AWS 5.2",
        "remediation": "Restrict ingress cidr_blocks to a private subnet instead of 0.0.0.0/0.",
    },
    "S3_PUBLIC_ACCESS": {
        "severity": "CRITICAL",
        "compliance": "CIS AWS 2.1.5",
        "remediation": "Add aws_s3_bucket_public_access_block with all four flags set to true.",
    },
    "RDS_PUBLIC": {
        "severity": "CRITICAL",
        "compliance": "CIS AWS 2.3.2",
        "remediation": "Set publicly_accessible = false on the aws_db_instance resource.",
    },
    "RDS_UNENCRYPTED": {
        "severity": "HIGH",
        "compliance": "CIS AWS 2.3.1",
        "remediation": "Set storage_encrypted = true on the aws_db_instance resource.",
    },
    "S3_UNENCRYPTED": {
        "severity": "HIGH",
        "compliance": "CIS AWS 2.1.1",
        "remediation": "Attach aws_s3_bucket_server_side_encryption_configuration using AES256 or KMS.",
    },
    "MISSING_TAG": {
        "severity": "MEDIUM",
        "compliance": "Org Governance",
        "remediation": "Add non-empty Owner and Environment tags to the resource.",
    },
}

CHECKOV_METADATA = {
    "CKV_AWS_16": ("HIGH", "CIS AWS 2.3.1"),
    "CKV_AWS_17": ("CRITICAL", "CIS AWS 2.3.2"),
    "CKV_AWS_19": ("HIGH", "CIS AWS 2.1.1"),
    "CKV_AWS_20": ("CRITICAL", "CIS AWS 2.1.5"),
    "CKV_AWS_21": ("MEDIUM", "CIS AWS 2.1.3"),
    "CKV_AWS_24": ("CRITICAL", "CIS AWS 5.2"),
    "CKV_AWS_25": ("CRITICAL", "CIS AWS 5.3"),
    "CKV_AWS_53": ("CRITICAL", "CIS AWS 2.1.5"),
    "CKV_AWS_54": ("CRITICAL", "CIS AWS 2.1.5"),
    "CKV_AWS_55": ("CRITICAL", "CIS AWS 2.1.5"),
    "CKV_AWS_56": ("CRITICAL", "CIS AWS 2.1.5"),
}


def run_checkov(target_dir: str, config_file: str | None = None) -> tuple[list[dict], int]:
    target_path = Path(target_dir)
    if not target_path.exists():
        raise FileNotFoundError(f"Target directory not found: {target_dir}")

    executable = shutil.which("checkov") or "checkov"

    with tempfile.TemporaryDirectory() as tmpdir:
        cmd = [
            executable,
            "-d",
            str(target_path),
            "-o",
            "json",
            "--output-file-path",
            tmpdir,
            "--soft-fail",
        ]
        if config_file and Path(config_file).exists():
            cmd.extend(["--config-file", str(config_file)])

        proc = subprocess.run(cmd, capture_output=True, text=True)
        result_file = Path(tmpdir) / "results_json.json"

        if not result_file.exists():
            raise RuntimeError(f"Checkov failed (code {proc.returncode}): {proc.stderr or proc.stdout}")

        raw_data = json.loads(result_file.read_text(encoding="utf-8"))

    reports = raw_data if isinstance(raw_data, list) else [raw_data]
    findings = []
    passed_count = 0

    for report in reports:
        summary = report.get("summary", {})
        passed_count += int(summary.get("passed", 0))

        for item in report.get("results", {}).get("failed_checks", []):
            rule_id = item.get("check_id", "UNKNOWN")
            default_sev = (item.get("severity") or "HIGH").upper()
            severity, compliance = CHECKOV_METADATA.get(rule_id, (default_sev, "CIS AWS Benchmark"))
            file_path = str(item.get("file_path", "")).lstrip("/\\")
            guideline = item.get("guideline") or "Review Checkov AWS security baseline."

            findings.append(
                {
                    "tool": "checkov",
                    "rule_id": rule_id,
                    "severity": severity,
                    "compliance": compliance,
                    "resource": item.get("resource", "unknown"),
                    "file": file_path,
                    "message": item.get("check_name", "Checkov policy failure"),
                    "remediation": guideline,
                }
            )

    return findings, passed_count


def run_conftest(target_dir: str, policy_dir: str) -> tuple[list[dict], int]:
    target_path = Path(target_dir)
    policy_path = Path(policy_dir)

    if not target_path.exists():
        raise FileNotFoundError(f"Target directory not found: {target_dir}")
    if not policy_path.exists():
        raise FileNotFoundError(f"Policy directory not found: {policy_dir}")

    tf_files = sorted(str(p) for p in target_path.rglob("*.tf"))
    if not tf_files:
        return [], 0

    executable = shutil.which("conftest") or "conftest"
    cmd = [executable, "test", *tf_files, "-p", str(policy_path), "--output", "json"]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    if proc.returncode not in (0, 1):
        raise RuntimeError(f"Conftest failed (code {proc.returncode}): {proc.stderr or proc.stdout}")

    raw_data = json.loads(proc.stdout)
    findings = []
    passed_count = 0

    for entry in raw_data:
        passed_count += int(entry.get("successes", 0))
        filename = str(entry.get("filename", "")).replace("\\", "/")

        for failure in entry.get("failures", []):
            raw_msg = failure.get("msg", "")
            if ": " in raw_msg:
                rule_id, detail = raw_msg.split(": ", 1)
            else:
                rule_id, detail = "OPA_POLICY", raw_msg

            meta = REGO_METADATA.get(
                rule_id,
                {
                    "severity": "HIGH",
                    "compliance": "Custom OPA Policy",
                    "remediation": "Fix the Terraform configuration to satisfy the Rego policy.",
                },
            )

            findings.append(
                {
                    "tool": "opa-conftest",
                    "rule_id": rule_id,
                    "severity": meta["severity"],
                    "compliance": meta["compliance"],
                    "resource": filename,
                    "file": filename,
                    "message": detail,
                    "remediation": meta["remediation"],
                }
            )

    return findings, passed_count
