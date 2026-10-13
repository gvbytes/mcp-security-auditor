from __future__ import annotations

from mcp_security_auditor.core.models import AuditReport, Severity
from mcp_security_auditor.formatters.base import BaseFormatter


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


class MarkdownFormatter(BaseFormatter):
    def format(self, report: AuditReport) -> str:
        srv = report.server_info
        lines = [
            f"# MCP Security Audit: {srv.name}",
            "",
            f"- **Version:** `{srv.version}`",
            f"- **Protocol:** `{srv.protocol_version}`",
            f"- **Scope:** {report.tools_count} tools, {report.resources_count} resources, {report.prompts_count} prompts ({report.duration_seconds:.2f}s)",
            "",
        ]

        if not report.has_findings:
            lines.append("**Status:** PASSED — no issues flagged.")
            return "\n".join(lines)

        counts = ", ".join(
            f"{sev.value}: {report.count_by_severity(sev)}"
            for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
            if report.count_by_severity(sev) > 0
        )
        lines.extend(
            [
                f"**Status:** FAILED — {len(report.findings)} issue(s) ({counts})",
                "",
                "| Rule | Severity | CWE | Target | Description |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )

        for finding in report.findings:
            lines.append(
                f"| `{_escape_cell(finding.rule_id)}` | **{finding.severity.value}** | "
                f"{_escape_cell(finding.cwe)} | `{_escape_cell(finding.target_name)}` | "
                f"{_escape_cell(finding.description)} |"
            )

        lines.extend(["", "## Remediation Notes", ""])
        for idx, finding in enumerate(report.findings, start=1):
            lines.append(
                f"{idx}. **{finding.rule_id}** (`{finding.target_name}`): {finding.remediation}"
            )

        return "\n".join(lines)
