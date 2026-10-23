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
from mcp_security_auditor.formatters import ConsoleFormatter, JsonFormatter, SarifFormatter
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
    parser = argparse.ArgumentParser(prog="mcp-security-auditor")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    target_group = parser.add_mutually_exclusive_group(required=False)
    target_group.add_argument("--stdio")
    target_group.add_argument("-c", "--config")
    target_group.add_argument("--claude", action="store_true")

    parser.add_argument("--format", choices=["console", "json", "sarif"], default=local_defaults.get("format", "console"))
    parser.add_argument("-o", "--output")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "none"], default=local_defaults.get("fail_on", "high"))
    parser.add_argument("--ignore-rules", default=",".join(local_defaults.get("ignore_rules", [])))
    parser.add_argument("--exclude-tools", default=",".join(local_defaults.get("exclude_tools", [])))
    parser.add_argument("--timeout", type=float, default=float(local_defaults.get("timeout", 10.0)))
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")

    parsed = parser.parse_args(args)
    if not (parsed.stdio or parsed.config or parsed.claude):
        parser.error("Specify --stdio, --config, or --claude.")
    return parsed


def extract_server_specs_from_config(config_path: Path) -> Dict[str, Tuple[str, Optional[Dict[str, str]]]]:
    with open(config_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    servers_dict = data.get("mcpServers", {})
    if not isinstance(servers_dict, dict) or not servers_dict:
        raise ValueError(f"No 'mcpServers' definition found in '{config_path}'.")
    specs: Dict[str, Tuple[str, Optional[Dict[str, str]]]] = {}
    for name, srv in servers_dict.items():
        if not isinstance(srv, dict) or not srv.get("command"):
            continue
        full_cmd = shlex.join([str(srv["command"])] + [str(a) for a in srv.get("args", [])])
        raw_env = srv.get("env")
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else None
        specs[name] = (full_cmd, env)
    return specs


def extract_servers_from_config(config_path: Path) -> Dict[str, str]:
    return {name: cmd for name, (cmd, _) in extract_server_specs_from_config(config_path).items()}


async def audit_single_server(
    command: str, server_name: str, timeout: float, ignore_rules: Set[str], exclude_tools: Set[str], env: Optional[Dict[str, str]] = None,
) -> AuditReport:
    registry = create_default_registry(ignore_rules=ignore_rules, exclude_tools=exclude_tools)
    report = await MCPSecurityAuditor(command=command, timeout=timeout, registry=registry, env=env).audit()
    if server_name:
        for finding in report.findings:
            finding.target_name = f"[{server_name}] {finding.target_name}"
    return report


async def run_audit(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)
    ignore_rules = {r.strip().upper() for r in args.ignore_rules.split(",") if r.strip()}
    exclude_tools = {t.strip().lower() for t in args.exclude_tools.split(",") if t.strip()}
    server_targets: Dict[str, Tuple[str, Optional[Dict[str, str]]]] = {}

    if args.claude:
        cfg = find_claude_desktop_config()
        if not cfg:
            sys.stderr.write("Could not locate Claude Desktop config file.\n")
            return 2
        server_targets = extract_server_specs_from_config(cfg)
    elif args.config:
        server_targets = extract_server_specs_from_config(Path(args.config))
    else:
        server_targets = {"": (args.stdio, None)}

    all_findings: List[Finding] = []
    total_tools = total_resources = total_prompts = 0
    total_duration = 0.0
    primary_meta = ServerMetadata(name="Aggregated Audit", version="1.0.0")
    is_multi = len(server_targets) > 1

    for srv_name, (cmd, env) in server_targets.items():
        sub_report = await audit_single_server(cmd, srv_name if is_multi else "", args.timeout, ignore_rules, exclude_tools, env=env)
        all_findings.extend(sub_report.findings)
        total_tools += sub_report.tools_count
        total_resources += sub_report.resources_count
        total_prompts += sub_report.prompts_count
        total_duration += sub_report.duration_seconds
        if not is_multi:
            primary_meta = sub_report.server_info

    final_report = AuditReport(primary_meta, all_findings, total_tools, total_resources, total_prompts, total_duration)
    formatter = JsonFormatter() if args.format == "json" else SarifFormatter() if args.format == "sarif" else ConsoleFormatter(use_color=not args.no_color)
    output_str = formatter.format(final_report)
    if args.output:
        Path(args.output).write_text(output_str + "\n", encoding="utf-8")
    else:
        print(output_str)

    if args.fail_on != "none":
        max_sev = final_report.max_severity()
        if max_sev and max_sev >= _SEVERITY_CHOICES[args.fail_on]:
            return 1
    return 0


def main(args: Optional[list[str]] = None) -> int:
    return asyncio.run(run_audit(parse_args(args)))
