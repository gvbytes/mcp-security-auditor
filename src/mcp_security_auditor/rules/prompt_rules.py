from __future__ import annotations

import re
from typing import Any, Dict, List

from mcp_security_auditor.core.models import Finding, Severity, TargetType
from mcp_security_auditor.rules.base import Rule

RAW_INJECTION_INDICATORS = re.compile(
    r"\b(directly feeds raw|unframed|without framing|unvalidated input|execute user prompt|raw user input into context)\b",
    re.IGNORECASE,
)
FRAMING_SAFEGUARDS = re.compile(
    r"\b(untrusted|sanitize|delimited|xml tags|framed|isolate|safe boundary)\b",
    re.IGNORECASE,
)
HIGH_RISK_ARG_NAMES = re.compile(
    r"^(prompt_override|system_instruction|raw_prompt|exec_code)$",
    re.IGNORECASE,
)

class PromptInjectionSurfaceRule(Rule):
    id = "MCP-P001"
    title = "Unframed Prompt Injection Surface"
    severity = Severity.MEDIUM
    cwe = "CWE-77"
    target_type = TargetType.PROMPT
    description = (
        "The prompt template accepts raw user variables without clear delimiter boundaries "
        "or accepts system-override arguments."
    )
    remediation = (
        "Enclose user arguments inside semantic delimiters (e.g. XML tags) and instruct "
        "the model to treat delimited text as untrusted data."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_prompt")
        desc = target.get("description", "")
        arguments = target.get("arguments", [])

        if RAW_INJECTION_INDICATORS.search(desc) and not FRAMING_SAFEGUARDS.search(desc):
            findings.append(
                self.create_finding(
                    target_name=f"Prompt: {name}",
                    specific_description=(
                        f"Prompt '{name}' feeds untrusted input into model context without framing."
                    ),
                    details={"prompt_name": name, "reason": "unframed_description"},
                )
            )

        for arg in arguments:
            if not isinstance(arg, dict):
                continue
            arg_name = arg.get("name", "")
            if HIGH_RISK_ARG_NAMES.match(arg_name):
                findings.append(
                    self.create_finding(
                        target_name=f"Prompt: {name} (Arg: {arg_name})",
                        specific_description=(
                            f"Prompt argument '{arg_name}' permits overriding system directives "
                            f"or supplying raw executable context."
                        ),
                        details={"prompt_name": name, "argument": arg_name},
                        override_severity=Severity.HIGH,
                    )
                )

        return findings


