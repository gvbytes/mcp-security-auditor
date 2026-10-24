import json
import sys
from pathlib import Path
import pytest

from mcp_security_auditor.cli import extract_server_specs_from_config, extract_servers_from_config
from mcp_security_auditor.core.auditor import MCPSecurityAuditor
from mcp_security_auditor.core.client import MCPClient, MCPClientError
from mcp_security_auditor.core.models import Severity

MOCK_SERVER_SCRIPT = str(Path(__file__).resolve().parent / "mock_server.py")
CMD = f"{sys.executable} {MOCK_SERVER_SCRIPT}"



@pytest.mark.asyncio
async def test_mcp_client_handshake_and_lists():
    client = MCPClient(CMD)
    await client.connect()
    try:
        server_info = await client.initialize()
        assert server_info.name == "VulnerableMockMCPServer"
        assert server_info.version == "1.0.0"

        tools = await client.list_tools()
        assert len(tools) == 3
        tool_names = [t["name"] for t in tools]
        assert "execute_shell" in tool_names
        assert "add_integers" in tool_names

        resources = await client.list_resources()
        assert len(resources) == 3

        prompts = await client.list_prompts()
        assert len(prompts) == 2
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_mcp_client_invalid_command():
    client = MCPClient("non_existent_binary_xyz_12345")
    with pytest.raises(MCPClientError):
        await client.connect()


@pytest.mark.asyncio
async def test_mcp_client_empty_command():
    client = MCPClient("   ")
    with pytest.raises(MCPClientError):
        await client.connect()



@pytest.mark.asyncio
async def test_mcp_client_call_without_connect():
    client = MCPClient(CMD)
    with pytest.raises(MCPClientError):
        await client.call_method("tools/list")



@pytest.mark.asyncio
async def test_mcp_client_unknown_method_raises():
    client = MCPClient(CMD)
    await client.connect()
    try:
        await client.initialize()
        with pytest.raises(MCPClientError):
            await client.call_method("nonexistent/method")
    finally:
        await client.close()



@pytest.mark.asyncio
async def test_mcp_client_resource_templates_optional():
    client = MCPClient(CMD)
    await client.connect()
    try:
        await client.initialize()
        assert await client.list_resource_templates() == []
    finally:
        await client.close()



@pytest.mark.asyncio
async def test_mcp_client_env_passthrough(tmp_path):
    script = tmp_path / "env_srv.py"
    script.write_text(
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('id') is None: continue\n"
        "    res = {'jsonrpc':'2.0','id':req['id'],'result':{'protocolVersion':'2024-11-05','serverInfo':{'name':os.environ.get('TEST_SRV_NAME','?'),'version':'1'}}}\n"
        "    if req['method'] != 'initialize': res['result'] = {}\n"
        "    print(json.dumps(res), flush=True)\n"
    )
    client = MCPClient(f"{sys.executable} {script}", env={"TEST_SRV_NAME": "EnvVerified"})
    await client.connect()
    try:
        meta = await client.initialize()
        assert meta.name == "EnvVerified"
    finally:
        await client.close()



@pytest.mark.asyncio
async def test_mcp_client_skips_non_json_stdout(tmp_path):
    script = tmp_path / "noisy_srv.py"
    script.write_text(
        "import json, sys\n"
        "print('DEBUG server booting up', flush=True)\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('id') is None: continue\n"
        "    print('not valid json noise', flush=True)\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'protocolVersion':'2024-11-05','serverInfo':{'name':'Noisy','version':'1'}}}), flush=True)\n"
    )
    client = MCPClient(f"{sys.executable} {script}")
    await client.connect()
    try:
        meta = await client.initialize()
        assert meta.name == "Noisy"
    finally:
        await client.close()



@pytest.mark.asyncio
async def test_mcp_client_pagination_and_cycle_guard(tmp_path):
    script = tmp_path / "paged_srv.py"
    script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('id') is None: continue\n"
        "    if req['method'] == 'initialize':\n"
        "        res = {'protocolVersion':'2024-11-05','serverInfo':{'name':'Paged','version':'1'}}\n"
        "    else:\n"
        "        c = (req.get('params') or {}).get('cursor')\n"
        "        if not c: res = {'tools':[{'name':'t1'}],'nextCursor':'p2'}\n"
        "        else: res = {'tools':[{'name':'t2'}],'nextCursor':'p2'}\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':res}), flush=True)\n"
    )
    client = MCPClient(f"{sys.executable} {script}")
    await client.connect()
    try:
        await client.initialize()
        tools = await client.list_tools()
        assert [t['name'] for t in tools] == ['t1', 't2']
    finally:
        await client.close()



@pytest.mark.asyncio
async def test_mcp_security_auditor_end_to_end():
    auditor = MCPSecurityAuditor(CMD)
    report = await auditor.audit()

    assert report.server_info.name == "VulnerableMockMCPServer"
    assert report.tools_count == 3
    assert report.resources_count == 3
    assert report.prompts_count == 2
    assert report.has_findings

    high_findings = [f for f in report.findings if f.severity == Severity.HIGH]
    assert len(high_findings) >= 2

    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-T001" in rule_ids
    assert "MCP-R001" in rule_ids


def test_audit_snapshot_offline():
    manifest = {
        "name": "SnapshotServer",
        "version": "0.1.0",
        "tools": [
            {
                "name": "fetch_page",
                "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
            }
        ],
        "resources": [{"name": "remote", "uri": "http://example.com/feed.json"}],
        "prompts": [],
    }
    report = MCPSecurityAuditor().audit_snapshot(manifest)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-T004" in rule_ids
    assert "MCP-R004" in rule_ids


def test_extract_servers_from_config(tmp_path):
    cfg_file = tmp_path / "test_mcp_cfg.json"
    cfg_data = {
        "mcpServers": {
            "mock": {
                "command": "python3",
                "args": ["mock_server.py", "--flag"],
                "env": {"MCP_TOKEN": "dev123"},
            }
        }
    }
    cfg_file.write_text(json.dumps(cfg_data))

    servers = extract_servers_from_config(cfg_file)
    assert "mock" in servers
    assert "mock_server.py" in servers["mock"]

    specs = extract_server_specs_from_config(cfg_file)
    assert specs["mock"][1] == {"MCP_TOKEN": "dev123"}

