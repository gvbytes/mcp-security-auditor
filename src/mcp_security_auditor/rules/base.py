from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Set

from mcp_security_auditor.core.models import Finding, Severity, TargetType


class Rule(ABC):
    id: str
    title: str
    severity: Severity
    cwe: str
    target_type: TargetType
    description: str
    remediation: str

    @abstractmethod
    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        pass

    def create_finding(
        self,
        target_name: str,
        specific_description: str,
        details: Dict[str, Any] | None = None,
        override_severity: Severity | None = None,
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=override_severity or self.severity,
            target_type=self.target_type,
            target_name=target_name,
            description=specific_description,
            remediation=self.remediation,
            cwe=self.cwe,
            details=details or {},
        )


class RuleRegistry:
    def __init__(
        self,
        ignore_rules: Optional[Set[str]] = None,
        exclude_tools: Optional[Set[str]] = None,
        min_severity: Optional[Severity] = None,
    ) -> None:
        self.tool_rules: List[Rule] = []
        self.resource_rules: List[Rule] = []
        self.prompt_rules: List[Rule] = []
        self.ignore_rules = {r.strip().upper() for r in ignore_rules} if ignore_rules else set()
        self.exclude_tools = {t.strip().lower() for t in exclude_tools} if exclude_tools else set()
        self.min_severity = min_severity

    def register_tool_rule(self, rule: Rule) -> None:
        self.tool_rules.append(rule)

    def register_resource_rule(self, rule: Rule) -> None:
        self.resource_rules.append(rule)

    def register_prompt_rule(self, rule: Rule) -> None:
        self.prompt_rules.append(rule)

    def _run_rules(self, rules: List[Rule], target: Dict[str, Any]) -> List[Finding]:
        out: List[Finding] = []
        for rule in rules:
            if rule.id.upper() in self.ignore_rules:
                continue
            for finding in rule.evaluate(target):
                if self.min_severity and finding.severity < self.min_severity:
                    continue
                out.append(finding)
        return out

    def evaluate_tools(self, tools: List[Dict[str, Any]]) -> List[Finding]:
        findings: List[Finding] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            if str(tool.get("name", "")).lower() in self.exclude_tools:
                continue
            findings.extend(self._run_rules(self.tool_rules, tool))
        return findings

    def evaluate_resources(self, resources: List[Dict[str, Any]]) -> List[Finding]:
        findings: List[Finding] = []
        for resource in resources:
            if isinstance(resource, dict):
                findings.extend(self._run_rules(self.resource_rules, resource))
        return findings

    def evaluate_prompts(self, prompts: List[Dict[str, Any]]) -> List[Finding]:
        findings: List[Finding] = []
        for prompt in prompts:
            if isinstance(prompt, dict):
                findings.extend(self._run_rules(self.prompt_rules, prompt))
        return findings
