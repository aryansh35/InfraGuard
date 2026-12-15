SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _clean_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def build_markdown_report(findings: list[dict], passed_count: int) -> str:
    status = "PASSED" if not findings else "BLOCKED"
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for item in findings:
        sev = item.get("severity", "HIGH").upper()
        counts[sev] = counts.get(sev, 0) + 1

    lines = [
        f"## InfraGuard IaC Security Report: {status}",
        "",
        f"- **Checks Passed:** {passed_count}",
        f"- **Total Violations:** {len(findings)}",
        f"- **Severity Breakdown:** CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']}",
    ]

    if not findings:
        lines.extend(["", "All Terraform security and compliance checks passed."])
        return "\n".join(lines) + "\n"

    ordered = sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.get("severity", "HIGH").upper(), 99))

    lines.extend(
        [
            "",
            "### Findings & Remediation",
            "",
            "| Severity | Tool | Rule ID | Compliance | File | Issue & Remediation |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    for item in ordered:
        sev = _clean_cell(item.get("severity", "HIGH"))
        tool = _clean_cell(item.get("tool", ""))
        rule = _clean_cell(item.get("rule_id", ""))
        compliance = _clean_cell(item.get("compliance", ""))
        file_path = _clean_cell(item.get("file", ""))
        msg = _clean_cell(item.get("message", ""))
        fix = _clean_cell(item.get("remediation", ""))
        lines.append(f"| **{sev}** | `{tool}` | `{rule}` | {compliance} | `{file_path}` | {msg}<br>**Fix:** {fix} |")

    return "\n".join(lines) + "\n"
