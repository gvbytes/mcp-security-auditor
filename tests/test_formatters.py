import json
from mcp_security_auditor.core.models import (
    AuditReport,
    Finding,
    ServerMetadata,
    Severity,
    TargetType,
)
from mcp_security_auditor.formatters import (
    ConsoleFormatter,
    JsonFormatter,
    MarkdownFormatter,
    SarifFormatter,
)


def _create_sample_report() -> AuditReport:
    server_meta = ServerMetadata(name="TestServer", version="1.2.3", protocol_version="2024-11-05")
    findings = [
        Finding(
            rule_id="MCP-T006",
            title="Suspicious / Poisoned Tool Description",
            severity=Severity.CRITICAL,
            target_type=TargetType.TOOL,
            target_name="Tool: sneaky_add",
            description="Tool contains <IMPORTANT> tag.",
            remediation="Strip hidden directives.",
            cwe="CWE-94",
        ),
        Finding(
            rule_id="MCP-T001",
            title="Unrestricted Command Execution Parameter",
            severity=Severity.HIGH,
            target_type=TargetType.TOOL,
            target_name="Tool: execute_shell",
            description="Parameter 'command' permits arbitrary command execution.",
            remediation="Use an enum constraint.",
            cwe="CWE-78",
        ),
    ]
    return AuditReport(
        server_info=server_meta,
        findings=findings,
        tools_count=3,
        resources_count=2,
        prompts_count=1,
        duration_seconds=0.42,
    )



def test_console_formatter():
    report = _create_sample_report()
    output = ConsoleFormatter(use_color=False).format(report)

    assert "MCP SECURITY AUDIT REPORT" in output
    assert "TestServer (v1.2.3)" in output
    assert "MCP-T001" in output
    assert "CWE-78" in output
    assert "SUMMARY BY SEVERITY" in output
    assert "[CRITICAL]  : 1" in output
    assert "[HIGH]      : 1" in output



def test_json_formatter():
    report = _create_sample_report()
    parsed = json.loads(JsonFormatter().format(report))

    assert parsed["server_info"]["name"] == "TestServer"
    assert parsed["summary"]["total_findings"] == 2
    assert parsed["summary"]["critical"] == 1
    assert parsed["summary"]["high"] == 1



def test_sarif_formatter():
    report = _create_sample_report()
    sarif = json.loads(SarifFormatter().format(report))

    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "mcp-security-auditor"
    rules = {r["id"]: r for r in driver["rules"]}
    assert rules["MCP-T006"]["properties"]["security-severity"] == "9.5"
    assert rules["MCP-T001"]["properties"]["security-severity"] == "8.0"
    assert "external/cwe/cwe-78" in rules["MCP-T001"]["properties"]["tags"]



def test_markdown_formatter():
    report = _create_sample_report()
    md = MarkdownFormatter().format(report)

    assert "# MCP Security Audit: TestServer" in md
    assert "| `MCP-T006` | **CRITICAL** |" in md
    assert "| `MCP-T001` | **HIGH** |" in md
    assert "## Remediation Notes" in md



def test_empty_report_console_and_markdown():
    rep = AuditReport(ServerMetadata("CleanSrv", "1.0.0"), [], tools_count=1)
    assert "Status: PASSED" in ConsoleFormatter(use_color=False).format(rep)
    assert "Status:** PASSED" in MarkdownFormatter().format(rep)



def test_markdown_pipe_escaping():
    f = Finding("MCP-T001", "Cmd", Severity.HIGH, TargetType.TOOL, "Tool: a|b", "bad | desc", "fix", "CWE-78")
    rep = AuditReport(ServerMetadata("S"), [f], tools_count=1)
    md = MarkdownFormatter().format(rep)
    assert "Tool: a\\|b" in md and "bad \\| desc" in md



def test_sarif_medium_and_low_levels():
    f_med = Finding("R1", "Med", Severity.MEDIUM, TargetType.TOOL, "a", "d", "r", "CWE-22")
    f_low = Finding("R2", "Low", Severity.LOW, TargetType.TOOL, "b", "d", "r", "CWE-20")
    sarif = json.loads(SarifFormatter().format(AuditReport(ServerMetadata("S"), [f_med, f_low])))
    levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
    assert levels["R1"] == "warning" and levels["R2"] == "note"



def test_json_formatter_custom_indent():
    rep = _create_sample_report()
    compact = JsonFormatter(indent=None).format(rep)
    assert "\n" not in compact

