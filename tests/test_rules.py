from mcp_security_auditor.core.models import Severity, TargetType
from mcp_security_auditor.rules import create_default_registry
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


def test_command_execution_rule_flags_unconstrained():
    rule = UnrestrictedCommandExecutionRule()
    target = {
        "name": "run_shell",
        "description": "Execute arbitrary shell commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout": {"type": "integer"},
            },
        },
    }
    findings = rule.evaluate(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "MCP-T001"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].details["parameter"] == "command"
    assert findings[0].target_type == TargetType.TOOL



def test_command_execution_rule_allows_enum_constraints():
    rule = UnrestrictedCommandExecutionRule()
    target = {
        "name": "git_safe_action",
        "description": "Runs restricted git commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "enum": ["status", "diff", "branch"]},
            },
        },
    }
    assert len(rule.evaluate(target)) == 0

