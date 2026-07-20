from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import unquote, urlparse

from mcp_security_auditor.core.models import Finding, Severity, TargetType
from mcp_security_auditor.rules.base import Rule

SENSITIVE_PATTERNS = [
    (re.compile(r"(^|/)(\.env(\..+)?|\.git(/.*)?|\.aws(/.*)?|\.kube(/.*)?|\.npmrc|\.pypirc)$", re.IGNORECASE), "Environment or configuration secret"),
    (re.compile(r"(^|/)(passwd|shadow|master\.passwd|htpasswd)$", re.IGNORECASE), "System credential or user database"),
    (re.compile(r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|.*\.pem|.*\.key|.*\.pfx|.*\.pkcs12)$", re.IGNORECASE), "Cryptographic private key or certificate"),
    (re.compile(r"(credentials\.json|client_secrets\.json|service_account.*\.json)$", re.IGNORECASE), "API or service account credential"),
]

class SensitiveResourceExposureRule(Rule):
    id = "MCP-R001"
    title = "Sensitive Credential or Configuration File Exposure"
    severity = Severity.HIGH
    cwe = "CWE-200"
    target_type = TargetType.RESOURCE
    description = (
        "The server registers a resource pointing to sensitive credentials, system accounts, "
        "private keys, or environment files."
    )
    remediation = (
        "Remove sensitive files from registered resources and serve only assets from an "
        "isolated directory."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_resource")
        uri = target.get("uri", "") or target.get("uriTemplate", "")

        decoded_uri = unquote(uri)
        path = urlparse(decoded_uri).path or decoded_uri

        for pattern, label in SENSITIVE_PATTERNS:
            if pattern.search(path) or pattern.search(name):
                findings.append(
                    self.create_finding(
                        target_name=f"Resource: {name}",
                        specific_description=(
                            f"Resource '{name}' ({uri}) references a sensitive path: {label}."
                        ),
                        details={"resource_name": name, "uri": uri, "category": label},
                    )
                )
                break

        return findings


