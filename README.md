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

