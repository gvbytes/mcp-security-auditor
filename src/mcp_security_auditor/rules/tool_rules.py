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
    return has_enum or has_pattern


