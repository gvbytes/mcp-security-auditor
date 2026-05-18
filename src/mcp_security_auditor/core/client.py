from __future__ import annotations

import asyncio
import json
import logging
import os
import shlex
from typing import Any, Dict, List, Optional

from mcp_security_auditor import __version__
from mcp_security_auditor.core.models import ServerMetadata

logger = logging.getLogger(__name__)

# 4 MiB pipe buffer prevents asyncio LimitOverrunError on large tool catalogs.
_READ_LIMIT = 4 * 1024 * 1024


class MCPClientError(Exception):
    pass


class MCPClient:
    def __init__(
        self,
        command: str,
        timeout: float = 10.0,
        env: Optional[Dict[str, str]] = None,
    ):
        self.command = command
        self.timeout = timeout
        self.env = env
        self.process: Optional[asyncio.subprocess.Process] = None
        self._request_id = 1

    async def connect(self) -> None:
        cmd_parts = shlex.split(self.command)
        if not cmd_parts:
            raise MCPClientError("Server command cannot be empty.")

        proc_env = None
        if self.env:
            proc_env = os.environ.copy()
            proc_env.update({str(k): str(v) for k, v in self.env.items()})

        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd_parts,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=proc_env,
                limit=_READ_LIMIT,
            )
        except FileNotFoundError as exc:
            raise MCPClientError(f"Executable not found: {cmd_parts[0]}") from exc
        except Exception as exc:
            raise MCPClientError(f"Failed to spawn MCP process: {exc}") from exc

    async def _write_json(self, payload: Dict[str, Any]) -> None:
        if not self.process or not self.process.stdin:
            raise MCPClientError("Client is not connected to a server process.")
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        try:
            self.process.stdin.write(raw)
            await self.process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise MCPClientError(f"Server pipe closed while writing: {exc}") from exc

    async def send_notification(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._write_json(payload)

    async def call_method(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        if not self.process or not self.process.stdin or not self.process.stdout:
            raise MCPClientError("Client is not connected to a server process.")

        req_id = self._request_id
        self._request_id += 1

        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        await self._write_json(payload)
        effective_timeout = timeout or self.timeout

        async def read_response() -> Dict[str, Any]:
            assert self.process and self.process.stdout
            while True:
                line_bytes = await self.process.stdout.readline()
                if not line_bytes:
                    stderr_output = ""
                    if self.process.stderr:
                        try:
                            err_bytes = await asyncio.wait_for(
                                self.process.stderr.read(4096), timeout=0.5
                            )
                            stderr_output = err_bytes.decode("utf-8", errors="replace").strip()
                        except Exception:
                            pass
                    raise MCPClientError(
                        f"Server closed connection unexpectedly. Stderr: {stderr_output}"
                    )

                line = line_bytes.decode("utf-8", errors="replace").strip()
                if not line or not (line.startswith("{") and line.endswith("}")):
                    if line:
                        logger.debug("Ignoring non-JSON stdout line: %s", line)
                    continue

                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if data.get("id") == req_id:
                    if "error" in data:
                        err = data["error"]
                        code = err.get("code", "unknown")
                        msg = err.get("message", "No message provided")
                        raise MCPClientError(f"Server returned error [code {code}]: {msg}")
                    return data.get("result", {})

        try:
            return await asyncio.wait_for(read_response(), timeout=effective_timeout)
        except asyncio.TimeoutError as exc:
            raise MCPClientError(
                f"Timed out waiting for response to '{method}' after {effective_timeout}s"
            ) from exc

    async def initialize(self) -> ServerMetadata:
        result = await self.call_method(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-security-auditor", "version": __version__},
            },
        )

        server_info = result.get("serverInfo", {})
        metadata = ServerMetadata(
            name=server_info.get("name", "Unknown Server"),
            version=server_info.get("version", "0.0.0"),
            protocol_version=result.get("protocolVersion", "2024-11-05"),
            capabilities=result.get("capabilities", {}),
        )
        await self.send_notification("notifications/initialized")
        return metadata

    async def _list_paginated(self, method: str, key: str, optional: bool = False) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        seen_cursors: set[str] = set()

        while True:
            params: Optional[Dict[str, Any]] = {"cursor": cursor} if cursor else None
            try:
                result = await self.call_method(method, params)
            except MCPClientError as exc:
                if not optional:
                    logger.warning("%s call failed: %s", method, exc)
                break

            batch = result.get(key, [])
            if isinstance(batch, list):
                items.extend(batch)

            cursor = result.get("nextCursor")
            if not cursor or cursor in seen_cursors:
                break
            seen_cursors.add(cursor)

        return items

    async def list_tools(self) -> List[Dict[str, Any]]:
        return await self._list_paginated("tools/list", "tools")

    async def list_resources(self) -> List[Dict[str, Any]]:
        return await self._list_paginated("resources/list", "resources")

    async def list_resource_templates(self) -> List[Dict[str, Any]]:
        return await self._list_paginated("resources/templates/list", "resourceTemplates", optional=True)

    async def list_prompts(self) -> List[Dict[str, Any]]:
        return await self._list_paginated("prompts/list", "prompts")

    async def close(self) -> None:
        if not self.process:
            return

        try:
            if self.process.stdin:
                self.process.stdin.close()
                await self.process.stdin.wait_closed()
        except Exception:
            pass

        if self.process.returncode is None:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                self.process.kill()
                await self.process.wait()
