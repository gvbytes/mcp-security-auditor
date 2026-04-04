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


def test_audit_report_counts_and_max():
    f1 = Finding("R1", "T1", Severity.LOW, TargetType.TOOL, "a", "d", "r", "CWE-20")
    f2 = Finding("R2", "T2", Severity.CRITICAL, TargetType.TOOL, "b", "d", "r", "CWE-94")
    rep = AuditReport(ServerMetadata("Srv"), [f1, f2], tools_count=2, duration_seconds=0.12345)
    assert rep.has_findings
    assert rep.max_severity() == Severity.CRITICAL
    assert rep.count_by_severity(Severity.CRITICAL) == 1
    assert rep.to_dict()["summary"]["duration_seconds"] == 0.123


def test_severity_invalid_comparison():
    import pytest
    with pytest.raises(TypeError):
        _ = Severity.HIGH > 42
