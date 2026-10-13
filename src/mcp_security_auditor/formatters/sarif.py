from __future__ import annotations

import json
from typing import Any, Dict, List

from mcp_security_auditor import __version__
from mcp_security_auditor.core.models import AuditReport, Severity
from mcp_security_auditor.formatters.base import BaseFormatter

_SARIF_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


class SarifFormatter(BaseFormatter):
    def __init__(self, indent: int = 2) -> None:
        self.indent = indent

    def _severity_to_level(self, severity: Severity) -> str:
        if severity in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if severity == Severity.MEDIUM:
            return "warning"
        return "note"

    def format(self, report: AuditReport) -> str:
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in report.findings:
            if finding.rule_id not in rules_map:
                tags = ["security", "mcp", finding.target_type.value]
                if finding.cwe:
                    tags.append(f"external/cwe/{finding.cwe.lower()}")

                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title.replace(" ", ""),
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "help": {
                        "text": f"{finding.description}\n\nRemediation: {finding.remediation}",
                        "markdown": f"**{finding.title}**\n\n{finding.description}\n\n### Remediation\n{finding.remediation}",
                    },
                    "properties": {
                        "tags": tags,
                        "precision": "high",
                        "security-severity": _SARIF_SCORES.get(finding.severity, "5.0"),
                    },
                }

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": self._severity_to_level(finding.severity),
                    "message": {"text": f"{finding.title} - {finding.description}"},
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": finding.target_name,
                                    "kind": finding.target_type.value,
                                }
                            ]
                        }
                    ],
                }
            )

        sarif_doc: Dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-security-auditor",
                            "version": __version__,
                            "informationUri": "https://github.com/gvbytes/mcp-security-auditor",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

        return json.dumps(sarif_doc, indent=self.indent)
