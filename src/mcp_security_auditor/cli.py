from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import platform
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from mcp_security_auditor import __version__
from mcp_security_auditor.core.auditor import MCPSecurityAuditor
from mcp_security_auditor.core.models import AuditReport, Finding, ServerMetadata, Severity
from mcp_security_auditor.formatters import (
    ConsoleFormatter,
    JsonFormatter,
    MarkdownFormatter,
    SarifFormatter,
)
from mcp_security_auditor.rules import create_default_registry

logger = logging.getLogger(__name__)

_SEVERITY_CHOICES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def find_claude_desktop_config() -> Optional[Path]:
    system = platform.system()
    home = Path.home()

    if system == "Darwin":
        candidate = home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    elif system == "Windows":
        appdata = os.environ.get("APPDATA")
        candidate = Path(appdata) / "Claude" / "claude_desktop_config.json" if appdata else None
    else:
        candidate = home / ".config" / "Claude" / "claude_desktop_config.json"

    return candidate if candidate and candidate.is_file() else None


def find_cursor_config() -> Optional[Path]:
    candidate = Path.home() / ".cursor" / "mcp.json"
    return candidate if candidate.is_file() else None


def load_local_config() -> Dict[str, Any]:
    local_cfg = Path(".mcpauditor.json")
    if not local_cfg.is_file():
        return {}
    try:
        with open(local_cfg, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.warning("Failed to parse .mcpauditor.json: %s", exc)
        return {}


def parse_args(args: Optional[list[str]] = None) -> argparse.Namespace:
    local_defaults = load_local_config()

    parser = argparse.ArgumentParser(
        prog="mcp-security-auditor",
        description="Static and dynamic security auditor for Model Context Protocol (MCP) servers.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    target_group = parser.add_mutually_exclusive_group(required=False)
    target_group.add_argument("--stdio", help="Command to launch the MCP server over stdio.")
    target_group.add_argument("-c", "--config", help="Path to an MCP JSON config file.")
    target_group.add_argument(
        "--claude",
        action="store_true",
        help="Locate and audit servers configured in Claude Desktop.",
    )
    target_group.add_argument(
        "--cursor",
        action="store_true",
        help="Locate and audit servers configured in Cursor (~/.cursor/mcp.json).",
    )
    target_group.add_argument(
        "--manifest",
        help="Audit an exported MCP schema JSON snapshot offline without spawning a server.",
    )

    parser.add_argument(
        "--format",
        choices=["console", "json", "sarif", "markdown"],
        default=local_defaults.get("format", "console"),
        help="Report output format (default: console).",
    )
    parser.add_argument("-o", "--output", help="Write report to file instead of stdout.")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "none"],
        default=local_defaults.get("fail_on", "high"),
        help="Exit with code 1 when findings reach this severity (default: high).",
    )
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default=local_defaults.get("min_severity"),
        help="Filter out findings below this severity.",
    )
    parser.add_argument(
        "--ignore-rules",
        default=",".join(local_defaults.get("ignore_rules", [])),
        help="Comma-separated rule IDs to suppress (e.g. MCP-T003,MCP-P001).",
    )
    parser.add_argument(
        "--exclude-tools",
        default=",".join(local_defaults.get("exclude_tools", [])),
        help="Comma-separated tool names to skip.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(local_defaults.get("timeout", 10.0)),
        help="Timeout in seconds per MCP JSON-RPC call (default: 10.0).",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in console output.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging.")

    parsed = parser.parse_args(args)
    if parsed.timeout <= 0:
        parser.error("--timeout must be greater than 0.")
    if not (parsed.stdio or parsed.config or parsed.claude or parsed.cursor or parsed.manifest):
        parser.error("Specify one of --stdio, --config, --claude, --cursor, or --manifest.")
    return parsed


def extract_server_specs_from_config(
    config_path: Path,
) -> Dict[str, Tuple[str, Optional[Dict[str, str]]]]:
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        raise ValueError(f"Could not read config file '{config_path}': {exc}") from exc

    servers_dict = data.get("mcpServers", {})
    if not isinstance(servers_dict, dict) or not servers_dict:
        raise ValueError(f"No 'mcpServers' definition found in '{config_path}'.")

    specs: Dict[str, Tuple[str, Optional[Dict[str, str]]]] = {}
    for name, srv in servers_dict.items():
        if not isinstance(srv, dict):
            continue
        cmd = srv.get("command", "")
        if not cmd:
            continue
        args = srv.get("args", [])
        full_cmd = shlex.join([str(cmd)] + [str(a) for a in args])
        raw_env = srv.get("env")
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else None
        specs[name] = (full_cmd, env)

    return specs


def extract_servers_from_config(config_path: Path) -> Dict[str, str]:
    return {name: cmd for name, (cmd, _) in extract_server_specs_from_config(config_path).items()}


async def audit_single_server(
    command: str,
    server_name: str,
    timeout: float,
    ignore_rules: Set[str],
    exclude_tools: Set[str],
    min_severity: Optional[Severity] = None,
    env: Optional[Dict[str, str]] = None,
) -> AuditReport:
    registry = create_default_registry(
        ignore_rules=ignore_rules,
        exclude_tools=exclude_tools,
        min_severity=min_severity,
    )
    auditor = MCPSecurityAuditor(command=command, timeout=timeout, registry=registry, env=env)
    report = await auditor.audit()

    if server_name:
        for finding in report.findings:
            finding.target_name = f"[{server_name}] {finding.target_name}"

    return report


def audit_manifest_file(
    manifest_path: Path,
    ignore_rules: Set[str],
    exclude_tools: Set[str],
    min_severity: Optional[Severity] = None,
) -> AuditReport:
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as exc:
        raise ValueError(f"Could not load manifest '{manifest_path}': {exc}") from exc

    if not isinstance(manifest, dict):
        raise ValueError(f"Manifest '{manifest_path}' must contain a JSON object.")

    registry = create_default_registry(
        ignore_rules=ignore_rules,
        exclude_tools=exclude_tools,
        min_severity=min_severity,
    )
    return MCPSecurityAuditor(registry=registry).audit_snapshot(manifest)


async def run_audit(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="[%(levelname)s] %(name)s: %(message)s",
    )

    ignore_rules = {r.strip().upper() for r in args.ignore_rules.split(",") if r.strip()}
    exclude_tools = {t.strip().lower() for t in args.exclude_tools.split(",") if t.strip()}
    min_severity = _SEVERITY_CHOICES.get(args.min_severity) if args.min_severity else None

    if args.manifest:
        try:
            final_report = audit_manifest_file(
                Path(args.manifest),
                ignore_rules=ignore_rules,
                exclude_tools=exclude_tools,
                min_severity=min_severity,
            )
        except Exception as exc:
            sys.stderr.write(f"{exc}\n")
            return 2
    else:
        server_targets: Dict[str, Tuple[str, Optional[Dict[str, str]]]] = {}

        if args.claude:
            cfg = find_claude_desktop_config()
            if not cfg:
                sys.stderr.write("Could not locate Claude Desktop config file.\n")
                return 2
            try:
                server_targets = extract_server_specs_from_config(cfg)
            except Exception as exc:
                sys.stderr.write(f"{exc}\n")
                return 2
        elif args.cursor:
            cfg = find_cursor_config()
            if not cfg:
                sys.stderr.write("Could not locate Cursor MCP config (~/.cursor/mcp.json).\n")
                return 2
            try:
                server_targets = extract_server_specs_from_config(cfg)
            except Exception as exc:
                sys.stderr.write(f"{exc}\n")
                return 2
        elif args.config:
            try:
                server_targets = extract_server_specs_from_config(Path(args.config))
            except Exception as exc:
                sys.stderr.write(f"{exc}\n")
                return 2
        else:
            server_targets = {"": (args.stdio, None)}

        all_findings: List[Finding] = []
        total_tools = 0
        total_resources = 0
        total_prompts = 0
        total_duration = 0.0
        primary_meta = ServerMetadata(name="Aggregated Audit", version="1.0.0")
        is_multi = len(server_targets) > 1

        for srv_name, (cmd, env) in server_targets.items():
            if args.verbose or is_multi:
                logger.info("Auditing %s: %s", srv_name or "stdio target", cmd)

            try:
                sub_report = await audit_single_server(
                    command=cmd,
                    server_name=srv_name if is_multi else "",
                    timeout=args.timeout,
                    ignore_rules=ignore_rules,
                    exclude_tools=exclude_tools,
                    min_severity=min_severity,
                    env=env,
                )
            except Exception as exc:
                sys.stderr.write(f"Error auditing server '{srv_name or cmd}': {exc}\n")
                return 2

            all_findings.extend(sub_report.findings)
            total_tools += sub_report.tools_count
            total_resources += sub_report.resources_count
            total_prompts += sub_report.prompts_count
            total_duration += sub_report.duration_seconds
            if not is_multi:
                primary_meta = sub_report.server_info

        if is_multi:
            primary_meta = ServerMetadata(
                name=f"MCP Multi-Server ({len(server_targets)} servers)",
                version="1.0.0",
            )

        final_report = AuditReport(
            server_info=primary_meta,
            findings=all_findings,
            tools_count=total_tools,
            resources_count=total_resources,
            prompts_count=total_prompts,
            duration_seconds=total_duration,
        )

    if args.format == "json":
        formatter = JsonFormatter()
    elif args.format == "sarif":
        formatter = SarifFormatter()
    elif args.format == "markdown":
        formatter = MarkdownFormatter()
    else:
        formatter = ConsoleFormatter(use_color=not args.no_color)

    output_str = formatter.format(final_report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(output_str + "\n")
        except OSError as exc:
            sys.stderr.write(f"Failed to write report to {args.output}: {exc}\n")
            return 2
    else:
        print(output_str)

    if args.fail_on != "none":
        threshold = _SEVERITY_CHOICES[args.fail_on]
        max_sev = final_report.max_severity()
        if max_sev and max_sev >= threshold:
            return 1

    return 0


def main(args: Optional[list[str]] = None) -> int:
    return asyncio.run(run_audit(parse_args(args)))


if __name__ == "__main__":
    sys.exit(main())
