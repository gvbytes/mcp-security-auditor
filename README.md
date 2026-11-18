# MCP Security Auditor

Static and dynamic security scanner for Model Context Protocol (MCP) servers. Audits tool JSON schemas, resource URIs, and prompt templates over stdio or from exported JSON manifests, outputting Console, JSON, Markdown, or SARIF v2.1.0 reports.

## Rules

| Rule ID | Finding | Severity | CWE | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `MCP-T001` | Unrestricted Command Execution | `HIGH` | CWE-78 | Command/shell parameters missing `enum`, `const`, or `pattern` constraints. |
| `MCP-T002` | Arbitrary File Modification | `MEDIUM` | CWE-22 | Write/delete tools accepting unconstrained path parameters. |
| `MCP-T003` | Missing Input Schema Type | `LOW` | CWE-20 | Schema properties without `type`, `enum`, or composition keywords. |
| `MCP-T004` | Unconstrained URL / SSRF | `HIGH` | CWE-918 | Fetch/webhook URL parameters without host or regex restrictions. |
| `MCP-T005` | Raw SQL / Query Execution | `HIGH` | CWE-89 | Unparameterized SQL/query strings without enum or read-only guarantees. |
| `MCP-T006` | Poisoned Tool Description | `CRITICAL` | CWE-94 | Hidden instruction tags, exfiltration phrasing, or zero-width Unicode in tool metadata. |
| `MCP-T007` | Missing Destructive Annotation | `LOW`/`MEDIUM` | CWE-250 | Mutating tools omitting `destructiveHint=true` or claiming `readOnlyHint=true`. |
| `MCP-R001` | Sensitive Resource Exposure | `HIGH` | CWE-200 | Resources exposing `.env`, SSH keys, `passwd`, or cloud credential files. |
| `MCP-R002` | Root Filesystem Exposure | `MEDIUM` | CWE-552 | `file:///` or OS root directory mounts (`/etc`, `/var`, `/proc`). |
| `MCP-R003` | Path Traversal in Resource URI | `HIGH` | CWE-22 | Traversal segments (`../`, `%2e%2e%2f`) or unrestricted `file:///{path}` templates. |
| `MCP-R004` | Cleartext Remote Resource | `MEDIUM` | CWE-319 | Non-localhost `http://`, `ftp://`, or `ws://` resource URIs. |
| `MCP-P001` | Unframed Prompt Injection | `MEDIUM`/`HIGH` | CWE-77 | Unframed user inputs or override arguments (`system_instruction`, `raw_prompt`). |
| `MCP-P002` | Hidden Directive in Prompt | `HIGH` | CWE-116 | Stealth directive tags or invisible Unicode characters in prompt metadata. |

## Install

```bash
git clone https://github.com/gvbytes/mcp-security-auditor.git
cd mcp-security-auditor
pip install -e ".[dev]"
```

## Usage

Audit a stdio MCP server:

```bash
mcp-security-auditor --stdio "python path/to/server.py"
```

Audit configured desktop/editor servers or a static JSON manifest:

```bash
mcp-security-auditor --claude
mcp-security-auditor --cursor
mcp-security-auditor --config ~/.cursor/mcp.json
mcp-security-auditor --manifest exported_schema.json
```

Filter, suppress, and fail thresholds (also supported via `.mcpauditor.json`):

```bash
mcp-security-auditor --stdio "python server.py" \
  --min-severity medium \
  --fail-on high \
  --ignore-rules MCP-T003,MCP-P001 \
  --exclude-tools admin_shell
```

Example `.mcpauditor.json`:

```json
{
  "fail_on": "high",
  "min_severity": "low",
  "ignore_rules": ["MCP-T003"],
  "exclude_tools": ["admin_shell"]
}
```

## Reports

```bash
mcp-security-auditor --stdio "python server.py" --format json -o report.json
mcp-security-auditor --stdio "python server.py" --format markdown -o report.md
mcp-security-auditor --stdio "python server.py" --format sarif -o results.sarif
```

## Tests

```bash
pytest -v
```

## License

[MIT](LICENSE)
