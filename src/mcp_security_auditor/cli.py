from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from typing import Optional

from mcp_security_auditor.core.auditor import MCPSecurityAuditor
from mcp_security_auditor.formatters import ConsoleFormatter


def parse_args(args: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="mcp-security-auditor")
    parser.add_argument("--stdio", required=True, help="Command to launch MCP server over stdio.")
    parser.add_argument("--no-color", action="store_true")
    return parser.parse_args(args)


async def run_audit(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.WARNING)
    report = await MCPSecurityAuditor(command=args.stdio).audit()
    print(ConsoleFormatter(use_color=not args.no_color).format(report))
    return 1 if report.has_findings else 0


def main(args: Optional[list[str]] = None) -> int:
    return asyncio.run(run_audit(parse_args(args)))


if __name__ == "__main__":
    sys.exit(main())
