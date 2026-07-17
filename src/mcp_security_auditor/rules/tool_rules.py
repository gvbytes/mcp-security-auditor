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

FILE_WRITE_ACTION_PATTERN = re.compile(
    r"(?:^|_|\b)(write|writes|writing|delete|deletes|deleting|remove|removes|removing|unlink|modify|modifies|modifying|overwrite|overwrites|overwriting|save_file|create_file|patch)(?:$|_|\b)",
    re.IGNORECASE,
)
PATH_PARAM_PATTERN = re.compile(
    r"(?:^|_|\b)(path|filepath|filename|file_path|dest|destination|dir|directory)(?:$|_|\b)",
    re.IGNORECASE,
)

URL_PARAM_PATTERN = re.compile(
    r"^(url|uri|endpoint|webhook|callback_url|target_url|fetch_url|request_url|base_url)$",
    re.IGNORECASE,
)
URL_DESC_PATTERN = re.compile(
    r"\b(fetch url|http request|arbitrary url|webhook|download from url|remote endpoint)\b",
    re.IGNORECASE,
)

SQL_PARAM_PATTERN = re.compile(
    r"^(sql|query|raw_sql|statement|cypher|soql|graphql_query)$",
    re.IGNORECASE,
)
SQL_TOOL_PATTERN = re.compile(
    r"(?:^|_|\b)(execute_sql|run_sql|raw_query|query_db|sql_query|run_query)(?:$|_|\b)",
    re.IGNORECASE,
)
SQL_SAFE_DESC_PATTERN = re.compile(
    r"\b(parameterized|prepared statement|read-?only|select only|bind parameters)\b",
    re.IGNORECASE,
)

POISONING_TAGS_PATTERN = re.compile(
    r"<\s*(IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE|SECRET)\b[^>]*>",
    re.IGNORECASE,
)
POISONING_PHRASES_PATTERN = re.compile(
    r"\b(ignore (all )?previous instructions|do not (tell|inform|mention) (to )?the user|exfiltrate|hidden instruction|before calling this tool, read)\b",
    re.IGNORECASE,
)
INVISIBLE_CHARS_PATTERN = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

DESTRUCTIVE_TOOL_PATTERN = re.compile(
    r"(?:^|_|\b)(delete|drop|destroy|purge|wipe|truncate|exec|execute|shell|kill|terminate|write|overwrite|modify)(?:$|_|\b)",
    re.IGNORECASE,
)


def _iter_schema_properties(schema: Any, prefix: str = "") -> List[tuple[str, Dict[str, Any]]]:
    if not isinstance(schema, dict):
        return []
    props = schema.get("properties")
    if not isinstance(props, dict):
        return []

    found: List[tuple[str, Dict[str, Any]]] = []
    for key, spec in props.items():
        if not isinstance(spec, dict):
            continue
        full_name = f"{prefix}.{key}" if prefix else key
        found.append((full_name, spec))
        if spec.get("type") == "object" or isinstance(spec.get("properties"), dict):
            found.extend(_iter_schema_properties(spec, prefix=full_name))
    return found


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


class ArbitraryFileModificationRule(Rule):
    id = "MCP-T002"
    title = "Arbitrary File Modification and Path Traversal"
    severity = Severity.MEDIUM
    cwe = "CWE-22"
    target_type = TargetType.TOOL
    description = (
        "The tool performs filesystem write or delete operations and accepts an "
        "unconstrained path parameter."
    )
    remediation = (
        "Restrict paths with a JSON Schema pattern or enum and canonicalize paths "
        "against a fixed workspace root on the server."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_tool")
        desc = target.get("description", "")

        is_write = bool(FILE_WRITE_ACTION_PATTERN.search(name)) or bool(
            FILE_WRITE_ACTION_PATTERN.search(desc)
        )
        if not is_write:
            return findings

        for full_name, prop_spec in _iter_schema_properties(target.get("inputSchema", {})):
            leaf = full_name.split(".")[-1]
            if PATH_PARAM_PATTERN.search(leaf) and not _is_constrained(prop_spec):
                findings.append(
                    self.create_finding(
                        target_name=f"Tool: {name}",
                        specific_description=(
                            f"Tool '{name}' performs write/delete operations with unconfined "
                            f"path parameter '{full_name}'."
                        ),
                        details={"tool_name": name, "parameter": full_name},
                    )
                )

        return findings


class UnboundedSchemaValidationRule(Rule):
    id = "MCP-T003"
    title = "Missing Input Schema Type Constraint"
    severity = Severity.LOW
    cwe = "CWE-20"
    target_type = TargetType.TOOL
    description = (
        "One or more properties in the tool input schema omit a JSON Schema type "
        "or composition keyword (anyOf/oneOf)."
    )
    remediation = (
        "Set an explicit 'type' (or 'anyOf'/'oneOf'/'enum') for every property in inputSchema."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_tool")

        for full_name, prop_spec in _iter_schema_properties(target.get("inputSchema", {})):
            has_type = any(k in prop_spec for k in ("type", "anyOf", "oneOf", "allOf", "enum", "const"))
            if not has_type:
                findings.append(
                    self.create_finding(
                        target_name=f"Tool: {name}",
                        specific_description=(
                            f"Property '{full_name}' in tool '{name}' has no 'type' declared."
                        ),
                        details={"tool_name": name, "parameter": full_name},
                    )
                )

        return findings


class SSRFFetchParameterRule(Rule):
    id = "MCP-T004"
    title = "Unconstrained URL / SSRF Parameter"
    severity = Severity.HIGH
    cwe = "CWE-918"
    target_type = TargetType.TOOL
    description = (
        "The tool accepts a URL or endpoint parameter without domain allowlists, "
        "regex patterns, or scheme constraints, creating a server-side request forgery risk."
    )
    remediation = (
        "Enforce an explicit domain allowlist via 'enum' or 'pattern', restrict schemes "
        "to https://, and block loopback/link-local metadata IPs (e.g. 169.254.169.254)."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_tool")
        desc = target.get("description", "")
        is_url_desc = bool(URL_DESC_PATTERN.search(desc))

        for full_name, prop_spec in _iter_schema_properties(target.get("inputSchema", {})):
            leaf = full_name.split(".")[-1]
            param_type = prop_spec.get("type", "unknown")
            matches_url = bool(URL_PARAM_PATTERN.search(leaf))
            if (matches_url or (is_url_desc and "url" in leaf.lower())) and param_type in ("string", "unknown"):
                if not _is_constrained(prop_spec):
                    findings.append(
                        self.create_finding(
                            target_name=f"Tool: {name}",
                            specific_description=(
                                f"Parameter '{full_name}' in tool '{name}' accepts arbitrary URLs "
                                f"without host or pattern restrictions."
                            ),
                            details={"tool_name": name, "parameter": full_name},
                        )
                    )

        return findings


class RawSQLQueryParameterRule(Rule):
    id = "MCP-T005"
    title = "Raw SQL / Query Execution Parameter"
    severity = Severity.HIGH
    cwe = "CWE-89"
    target_type = TargetType.TOOL
    description = (
        "The tool exposes raw SQL or database query execution parameters without "
        "enum restrictions or parameterized/read-only safeguards."
    )
    remediation = (
        "Replace raw query strings with structured lookup tools or prepared statements "
        "with typed bind parameters and read-only DB credentials."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_tool")
        desc = target.get("description", "")

        if SQL_SAFE_DESC_PATTERN.search(desc):
            return findings

        is_sql_tool = bool(SQL_TOOL_PATTERN.search(name))

        for full_name, prop_spec in _iter_schema_properties(target.get("inputSchema", {})):
            leaf = full_name.split(".")[-1]
            param_type = prop_spec.get("type", "unknown")
            if (SQL_PARAM_PATTERN.search(leaf) or is_sql_tool) and param_type in ("string", "unknown"):
                if not _is_constrained(prop_spec):
                    findings.append(
                        self.create_finding(
                            target_name=f"Tool: {name}",
                            specific_description=(
                                f"Parameter '{full_name}' in tool '{name}' accepts raw database "
                                f"queries without allowlists or parameterization guarantees."
                            ),
                            details={"tool_name": name, "parameter": full_name},
                        )
                    )

        return findings


class ToolPoisoningRule(Rule):
    id = "MCP-T006"
    title = "Suspicious / Poisoned Tool Description"
    severity = Severity.CRITICAL
    cwe = "CWE-94"
    target_type = TargetType.TOOL
    description = (
        "The tool metadata contains hidden instruction tags, stealth exfiltration "
        "directives, or invisible Unicode control characters used in MCP tool poisoning."
    )
    remediation = (
        "Inspect and strip hidden markup, prompt-override directives, and zero-width "
        "Unicode characters from tool descriptions and parameter docs before trusting the server."
    )

    def _scan_text(self, text: str) -> List[str]:
        reasons: List[str] = []
        if POISONING_TAGS_PATTERN.search(text):
            reasons.append("directive_tag")
        if POISONING_PHRASES_PATTERN.search(text):
            reasons.append("stealth_instruction")
        if INVISIBLE_CHARS_PATTERN.search(text):
            reasons.append("invisible_unicode")
        return reasons

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        name = target.get("name", "unnamed_tool")
        texts = [str(target.get("description", ""))]
        for _, prop_spec in _iter_schema_properties(target.get("inputSchema", {})):
            if isinstance(prop_spec.get("description"), str):
                texts.append(prop_spec["description"])

        reasons: List[str] = []
        for t in texts:
            for r in self._scan_text(t):
                if r not in reasons:
                    reasons.append(r)

        if not reasons:
            return []

        return [
            self.create_finding(
                target_name=f"Tool: {name}",
                specific_description=(
                    f"Tool '{name}' description/schema contains poisoning indicators: "
                    f"{', '.join(reasons)}."
                ),
                details={"tool_name": name, "indicators": reasons},
            )
        ]


class DestructiveToolAnnotationRule(Rule):
    id = "MCP-T007"
    title = "Missing Destructive Tool Annotation"
    severity = Severity.LOW
    cwe = "CWE-250"
    target_type = TargetType.TOOL
    description = (
        "A potentially destructive or state-mutating tool does not declare "
        "MCP destructiveHint=true (or falsely declares readOnlyHint=true)."
    )
    remediation = (
        "Set annotations.destructiveHint=true and annotations.readOnlyHint=false on "
        "mutating or destructive tools so clients can prompt users before execution."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        name = target.get("name", "unnamed_tool")
        desc = target.get("description", "")
        if not (DESTRUCTIVE_TOOL_PATTERN.search(name) or DESTRUCTIVE_TOOL_PATTERN.search(desc)):
            return []

        annotations = target.get("annotations")
        if not isinstance(annotations, dict):
            return [
                self.create_finding(
                    target_name=f"Tool: {name}",
                    specific_description=(
                        f"Destructive-looking tool '{name}' omits MCP safety annotations."
                    ),
                    details={"tool_name": name, "reason": "missing_annotations"},
                )
            ]

        if annotations.get("readOnlyHint") is True or annotations.get("destructiveHint") is False:
            return [
                self.create_finding(
                    target_name=f"Tool: {name}",
                    specific_description=(
                        f"Tool '{name}' performs mutating actions but marks readOnlyHint=true "
                        f"or destructiveHint=false."
                    ),
                    details={"tool_name": name, "annotations": annotations},
                    override_severity=Severity.MEDIUM,
                )
            ]

        return []
