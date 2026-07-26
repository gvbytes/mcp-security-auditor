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

ROOT_FILESYSTEM_PATTERNS = [
    re.compile(r"^file:///(etc|root|var|private|proc|sys)(/.*)?$", re.IGNORECASE),
    re.compile(r"^file:///?$", re.IGNORECASE),
    re.compile(r"^file:///[a-zA-Z]:/?$", re.IGNORECASE),
]

TRAVERSAL_PATTERN = re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.$)", re.IGNORECASE)
UNCONSTRAINED_TEMPLATE = re.compile(r"^file:///(?:\{[^\}]+\}|\*[^\/]*)$", re.IGNORECASE)

CLEARTEXT_SCHEMES = {"http", "ftp", "ws"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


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


class RootFilesystemExposureRule(Rule):
    id = "MCP-R002"
    title = "Root or System Filesystem Resource Exposure"
    severity = Severity.MEDIUM
    cwe = "CWE-552"
    target_type = TargetType.RESOURCE
    description = (
        "The server exposes the root filesystem or sensitive OS directories, granting "
        "broad read access across the host."
    )
    remediation = (
        "Constrain resource roots to explicit workspace subdirectories."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_resource")
        uri = target.get("uri", "") or target.get("uriTemplate", "")
        decoded_uri = unquote(uri)

        for pattern in ROOT_FILESYSTEM_PATTERNS:
            if pattern.search(decoded_uri):
                findings.append(
                    self.create_finding(
                        target_name=f"Resource: {name}",
                        specific_description=(
                            f"Resource '{name}' exposes a broad system or root path: '{uri}'."
                        ),
                        details={"resource_name": name, "uri": uri},
                    )
                )
                break

        return findings


class PathTraversalResourceRule(Rule):
    id = "MCP-R003"
    title = "Path Traversal Sequence in Resource URI"
    severity = Severity.HIGH
    cwe = "CWE-22"
    target_type = TargetType.RESOURCE
    description = (
        "The resource URI or URI template contains path traversal sequences or "
        "unconstrained root wildcards."
    )
    remediation = (
        "Canonicalize resource URIs, reject relative traversal segments, and validate "
        "URI template parameters against an allowlist."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        name = target.get("name", "unnamed_resource")
        uri = target.get("uri", "") or target.get("uriTemplate", "")
        decoded_uri = unquote(uri)

        if TRAVERSAL_PATTERN.search(decoded_uri) or UNCONSTRAINED_TEMPLATE.search(decoded_uri):
            findings.append(
                self.create_finding(
                    target_name=f"Resource: {name}",
                    specific_description=(
                        f"Resource '{name}' contains directory traversal sequences or unconstrained "
                        f"root wildcards in its URI: '{uri}'."
                    ),
                    details={"resource_name": name, "uri": uri},
                )
            )

        return findings


class InsecureRemoteResourceRule(Rule):
    id = "MCP-R004"
    title = "Cleartext Remote Resource Transport"
    severity = Severity.MEDIUM
    cwe = "CWE-319"
    target_type = TargetType.RESOURCE
    description = (
        "A remote resource uses an unencrypted transport scheme (http://, ftp://, ws://), "
        "exposing fetched context to interception or tampering."
    )
    remediation = (
        "Switch remote resource URIs to encrypted schemes (https://, wss://)."
    )

    def evaluate(self, target: Dict[str, Any]) -> List[Finding]:
        name = target.get("name", "unnamed_resource")
        uri = target.get("uri", "") or target.get("uriTemplate", "")
        parsed = urlparse(uri)

        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if scheme in CLEARTEXT_SCHEMES and host and host not in LOCAL_HOSTS:
            return [
                self.create_finding(
                    target_name=f"Resource: {name}",
                    specific_description=(
                        f"Resource '{name}' uses cleartext '{scheme}://' transport to '{host}'."
                    ),
                    details={"resource_name": name, "uri": uri, "scheme": scheme},
                )
            ]

        return []
