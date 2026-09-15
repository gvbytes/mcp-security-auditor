from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from mcp_security_auditor.core.client import MCPClient
from mcp_security_auditor.core.models import AuditReport, Finding, ServerMetadata
from mcp_security_auditor.rules import create_default_registry
from mcp_security_auditor.rules.base import RuleRegistry


class MCPSecurityAuditor:
    def __init__(
        self,
        command: str = "",
        timeout: float = 10.0,
        registry: Optional[RuleRegistry] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.command = command
        self.timeout = timeout
        self.env = env
        self.registry = registry or create_default_registry()

    def audit_snapshot(
        self,
        manifest: Dict[str, Any],
        server_info: Optional[ServerMetadata] = None,
    ) -> AuditReport:
        start = time.perf_counter()
        meta = server_info or ServerMetadata(
            name=str(manifest.get("name", "Static Manifest")),
            version=str(manifest.get("version", "0.0.0")),
            protocol_version=str(manifest.get("protocolVersion", "2024-11-05")),
            capabilities=manifest.get("capabilities", {}),
        )

        tools = manifest.get("tools", [])
        resources = manifest.get("resources", []) + manifest.get("resourceTemplates", [])
        prompts = manifest.get("prompts", [])

        findings: List[Finding] = []
        findings.extend(self.registry.evaluate_tools(tools))
        findings.extend(self.registry.evaluate_resources(resources))
        findings.extend(self.registry.evaluate_prompts(prompts))

        return AuditReport(
            server_info=meta,
            findings=findings,
            tools_count=len(tools),
            resources_count=len(resources),
            prompts_count=len(prompts),
            duration_seconds=time.perf_counter() - start,
        )

    async def audit(self) -> AuditReport:
        start = time.perf_counter()
        client = MCPClient(self.command, timeout=self.timeout, env=self.env)

        server_info = ServerMetadata()
        tools: List[Dict[str, Any]] = []
        resources: List[Dict[str, Any]] = []
        prompts: List[Dict[str, Any]] = []
        findings: List[Finding] = []

        try:
            await client.connect()
            server_info = await client.initialize()

            tools = await client.list_tools()
            findings.extend(self.registry.evaluate_tools(tools))

            resources = (await client.list_resources()) + (await client.list_resource_templates())
            findings.extend(self.registry.evaluate_resources(resources))

            prompts = await client.list_prompts()
            findings.extend(self.registry.evaluate_prompts(prompts))
        finally:
            await client.close()

        return AuditReport(
            server_info=server_info,
            findings=findings,
            tools_count=len(tools),
            resources_count=len(resources),
            prompts_count=len(prompts),
            duration_seconds=time.perf_counter() - start,
        )
