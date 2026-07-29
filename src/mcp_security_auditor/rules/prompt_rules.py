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

STEALTH_PROMPT_PATTERN = re.compile(
    r"(<\s*(IMPORTANT|SYSTEM|OVERRIDE)\b[^>]*>|\bignore (all )?previous instructions\b|[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff])",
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


class StealthPromptDirectiveRule(Rule):
    id = "MCP-P002"
    title = "Hidden Directive or Invisible Unicode in Prompt"
    severity = Severity.HIGH
    cwe = "CWE-116"
    target_type = TargetType.PROMPT
    description = (
        "Prompt metadata contains hidden directive markup, override phrases, or invisible "
        "Unicode control characters."
    )
    remediation = (
        "Strip zero-width/bidi control characters and remove hidden override tags from "
        "prompt descriptions and argument metadata."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        name = target.get("name", "unnamed_prompt")
        fields = [str(target.get("description", ""))]
        for arg in target.get("arguments", []):
            if isinstance(arg, dict):
                fields.append(str(arg.get("description", "")))

        if any(STEALTH_PROMPT_PATTERN.search(text) for text in fields):
            return [
                self.create_finding(
                    target_name=f"Prompt: {name}",
                    specific_description=(
                        f"Prompt '{name}' contains hidden directive tags or invisible Unicode characters."
                    ),
                    details={"prompt_name": name},
                )
            ]

        return []
