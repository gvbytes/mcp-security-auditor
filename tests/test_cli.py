import json
from pathlib import Path
from unittest.mock import patch

from mcp_security_auditor.cli import main, parse_args



def test_cli_manifest_markdown_output(tmp_path):
    manifest = {
        "name": "StaticDemo",
        "version": "1.0.0",
        "tools": [
            {
                "name": "run_sql",
                "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}},
            }
        ],
        "resources": [],
        "prompts": [],
    }
    manifest_file = tmp_path / "manifest.json"
    out_file = tmp_path / "report.md"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    code = main(
        [
            "--manifest",
            str(manifest_file),
            "--format",
            "markdown",
            "--fail-on",
            "high",
            "-o",
            str(out_file),
        ]
    )
    assert code == 1
    content = out_file.read_text(encoding="utf-8")
    assert "# MCP Security Audit: StaticDemo" in content
    assert "MCP-T005" in content



def test_cli_manifest_min_severity_passes_fail_on(tmp_path):
    manifest = {
        "name": "StaticDemo",
        "tools": [
            {
                "name": "untyped_helper",
                "inputSchema": {"type": "object", "properties": {"x": {"description": "any"}}},
            }
        ],
        "resources": [],
        "prompts": [],
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    code = main(["--manifest", str(manifest_file), "--min-severity", "high", "--fail-on", "high"])
    assert code == 0



def test_cli_cursor_flag_missing_config(tmp_path):
    with patch("mcp_security_auditor.cli.Path.home", return_value=tmp_path):
        code = main(["--cursor"])
    assert code == 2



def test_cli_rejects_non_positive_timeout():
    import pytest

    with pytest.raises(SystemExit):
        parse_args(["--manifest", "x.json", "--timeout", "0"])



def test_cli_loads_mcpauditor_json(tmp_path, monkeypatch):
    from mcp_security_auditor.cli import load_local_config
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".mcpauditor.json").write_text('{"fail_on": "critical"}')
    assert load_local_config()["fail_on"] == "critical"



def test_cli_invalid_mcpauditor_json_returns_empty(tmp_path, monkeypatch):
    from mcp_security_auditor.cli import load_local_config
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".mcpauditor.json").write_text('{bad json')
    assert load_local_config() == {}



def test_cli_ignore_rules_and_exclude_tools(tmp_path):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"name": "S", "tools": [{"name": "sh", "inputSchema": {"properties": {"command": {"type": "string"}}}}], "resources": [], "prompts": []}))
    assert main(["--manifest", str(m), "--ignore-rules", "MCP-T001", "--fail-on", "high"]) == 0
    assert main(["--manifest", str(m), "--exclude-tools", "sh", "--fail-on", "low"]) == 0



def test_cli_fail_on_none_always_zero(tmp_path):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"name": "S", "tools": [{"name": "x", "description": "<IMPORTANT>hi</IMPORTANT>", "inputSchema": {"properties": {}}}], "resources": [], "prompts": []}))
    assert main(["--manifest", str(m), "--fail-on", "none"]) == 0



def test_cli_stdio_mock_server_runs(capsys):
    import sys
    mock_path = Path(__file__).resolve().parent / "mock_server.py"
    code = main(["--stdio", f"{sys.executable} {mock_path}", "--format", "json", "--fail-on", "high"])
    assert code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["server_info"]["name"] == "VulnerableMockMCPServer"



def test_cli_cursor_config_found(tmp_path, monkeypatch):
    from mcp_security_auditor.cli import find_cursor_config
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg_dir = tmp_path / ".cursor"
    cfg_dir.mkdir()
    cfg = cfg_dir / "mcp.json"
    cfg.write_text("{}")
    assert find_cursor_config() == cfg



def test_cli_missing_manifest_returns_2(tmp_path):
    assert main(["--manifest", str(tmp_path / "missing.json")]) == 2

