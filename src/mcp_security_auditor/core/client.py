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

