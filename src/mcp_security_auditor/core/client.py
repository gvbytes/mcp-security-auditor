from __future__ import annotations

import asyncio
import json
import logging
import shlex
from typing import Any, Dict, List, Optional

from mcp_security_auditor import __version__
from mcp_security_auditor.core.models import ServerMetadata

logger = logging.getLogger(__name__)


class MCPClientError(Exception):
    pass


class MCPClient:
    def __init__(self, command: str, timeout: float = 10.0):
        self.command = command
        self.timeout = timeout
        self.process: Optional[asyncio.subprocess.Process] = None
        self._request_id = 1

    async def connect(self) -> None:
        cmd_parts = shlex.split(self.command)
        if not cmd_parts:
            raise MCPClientError("Server command cannot be empty.")
        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd_parts, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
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
