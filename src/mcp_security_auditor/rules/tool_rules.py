from __future__ import annotations

import re
from typing import Any, Dict, List

from mcp_security_auditor.core.models import Finding, Severity, TargetType
from mcp_security_auditor.rules.base import Rule

COMMAND_PARAM_PATTERN = re.compile(
    r"^(command|cmd|exec|shell|script|bash|powershell|args|code)$",
    re.IGNORECASE,
)
COMMAND_DESC_PATTERN = re.compile(
    r"\b(shell command|execute shell|arbitrary command|run command|system command)\b",
    re.IGNORECASE,
)

def _iter_schema_properties(schema: Any, prefix: str = "") -> List[tuple[str, Dict[str, Any]]]:
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        return []
    return [(k, v) for k, v in schema["properties"].items() if isinstance(v, dict)]


def _is_constrained(spec: Dict[str, Any]) -> bool:
    has_enum = isinstance(spec.get("enum"), list) and len(spec["enum"]) > 0
    has_pattern = isinstance(spec.get("pattern"), str) and len(spec["pattern"]) > 0
    has_const = "const" in spec
    return has_enum or has_pattern or has_const


class UnrestrictedCommandExecutionRule(Rule):
    id = "MCP-T001"
    title = "Unrestricted Command Execution Parameter"
    severity = Severity.HIGH
    cwe = "CWE-78"
    target_type = TargetType.TOOL
    description = (
        "The tool schema exposes command or script execution parameters without "
        "enum, const, or regex pattern restrictions."
    )
    remediation = (
        "Constrain input parameters with a strict 'enum' allowlist or 'pattern' regex "
        "in the JSON Schema, or run execution inside an isolated sandbox."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_tool")
        desc = target.get("description", "")
        props = _iter_schema_properties(target.get("inputSchema", {}))
        is_cmd_desc = bool(COMMAND_DESC_PATTERN.search(desc))

        for full_name, prop_spec in props:
            leaf = full_name.split(".")[-1]
            param_type = prop_spec.get("type", "unknown")
            matches_param = bool(COMMAND_PARAM_PATTERN.search(leaf))

            # Avoid flagging numeric/boolean knobs (timeout, dry_run) solely from tool description.
            is_string_or_untyped = param_type in ("string", "array", "unknown")
            if (matches_param or (is_cmd_desc and is_string_or_untyped)) and not _is_constrained(prop_spec):
                findings.append(
                    self.create_finding(
                        target_name=f"Tool: {name}",
                        specific_description=(
                            f"Parameter '{full_name}' in tool '{name}' permits arbitrary command "
                            f"execution without enum or pattern constraints."
                        ),
                        details={
                            "tool_name": name,
                            "parameter": full_name,
                            "schema_type": param_type,
                        },
                    )
                )

        return findings


