from typing import Optional, Set

from mcp_security_auditor.core.models import Severity
from mcp_security_auditor.rules.base import RuleRegistry
from mcp_security_auditor.rules.prompt_rules import (
    PromptInjectionSurfaceRule,
    StealthPromptDirectiveRule,
)
from mcp_security_auditor.rules.resource_rules import (
    InsecureRemoteResourceRule,
    PathTraversalResourceRule,
    RootFilesystemExposureRule,
    SensitiveResourceExposureRule,
)
from mcp_security_auditor.rules.tool_rules import (
    ArbitraryFileModificationRule,
    DestructiveToolAnnotationRule,
    RawSQLQueryParameterRule,
    SSRFFetchParameterRule,
    ToolPoisoningRule,
    UnboundedSchemaValidationRule,
    UnrestrictedCommandExecutionRule,
)


def create_default_registry(
    ignore_rules: Optional[Set[str]] = None,
    exclude_tools: Optional[Set[str]] = None,
    min_severity: Optional[Severity] = None,
) -> RuleRegistry:
    registry = RuleRegistry(
        ignore_rules=ignore_rules,
        exclude_tools=exclude_tools,
        min_severity=min_severity,
    )

    registry.register_tool_rule(UnrestrictedCommandExecutionRule())
    registry.register_tool_rule(ArbitraryFileModificationRule())
    registry.register_tool_rule(UnboundedSchemaValidationRule())
    registry.register_tool_rule(SSRFFetchParameterRule())
    registry.register_tool_rule(RawSQLQueryParameterRule())
    registry.register_tool_rule(ToolPoisoningRule())
    registry.register_tool_rule(DestructiveToolAnnotationRule())

    registry.register_resource_rule(SensitiveResourceExposureRule())
    registry.register_resource_rule(RootFilesystemExposureRule())
    registry.register_resource_rule(PathTraversalResourceRule())
    registry.register_resource_rule(InsecureRemoteResourceRule())

    registry.register_prompt_rule(PromptInjectionSurfaceRule())
    registry.register_prompt_rule(StealthPromptDirectiveRule())

    return registry
