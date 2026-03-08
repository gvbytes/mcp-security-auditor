from mcp_security_auditor.core.models import AuditReport, Finding, ServerMetadata, Severity, TargetType


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert Severity.HIGH >= Severity.HIGH
    assert Severity.LOW <= Severity.MEDIUM


def test_finding_to_dict():
    f = Finding("MCP-T001", "Cmd", Severity.HIGH, TargetType.TOOL, "Tool: x", "desc", "fix", "CWE-78")
    d = f.to_dict()
    assert d["rule_id"] == "MCP-T001" and d["severity"] == "HIGH" and d["target_type"] == "tool"


def test_server_metadata_to_dict():
    meta = ServerMetadata(name="S", version="1.2", protocol_version="2024-11-05", capabilities={"tools": {}})
    assert meta.to_dict()["name"] == "S" and "tools" in meta.to_dict()["capabilities"]


def test_audit_report_empty():
    rep = AuditReport(ServerMetadata())
    assert not rep.has_findings
    assert rep.max_severity() is None
    assert rep.count_by_severity(Severity.HIGH) == 0
