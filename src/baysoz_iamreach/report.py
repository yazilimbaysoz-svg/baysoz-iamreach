"""Text, JSON and SARIF 2.1.0 renderers for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

Output is deterministic: no timestamps, no host paths beyond the requested
source string, and findings are pre-sorted by the scanner.
"""

from __future__ import annotations

import json
from typing import Any

from . import HOMEPAGE, TOOL_NAME, VENDOR
from .model import Finding, ScanResult

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.0",
}


def _summary_line(result: ScanResult) -> str:
    summary = result.summary()
    parts = ", ".join(
        f"{name}={summary[name]}" for name in ("critical", "high", "medium", "low", "info")
    )
    return f"findings: {summary['total']} ({parts})"


def render_text(result: ScanResult) -> str:
    """Render a human-readable report."""
    lines = [
        f"{TOOL_NAME} {result.tool_version} — {VENDOR}",
        f"source: {result.source}",
        f"identities: {result.identities}",
        _summary_line(result),
    ]
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    for finding in result.findings:
        lines.append("")
        lines.append(f"[{finding.severity.upper()}] {finding.rule_id}  {finding.title}")
        lines.append(f"  identity: {finding.identity}")
        lines.append(f"  message: {finding.message}")
        if finding.evidence:
            lines.append("  evidence:")
            lines.extend(f"    - {item}" for item in finding.evidence)
        if finding.witness:
            lines.append("  witness:")
            lines.extend(
                f"    {index}. {step}" for index, step in enumerate(finding.witness, 1)
            )
        if finding.mitigation:
            lines.append(f"  mitigation: {finding.mitigation}")
    return "\n".join(lines) + "\n"


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": {
            "name": TOOL_NAME,
            "version": result.tool_version,
            "vendor": VENDOR,
            "homepage": HOMEPAGE,
        },
        "source": result.source,
        "identities": result.identities,
        "summary": result.summary(),
        "findings": [finding.to_dict() for finding in result.findings],
    }


def render_json(result: ScanResult) -> str:
    """Render a stable JSON report."""
    return json.dumps(result_to_dict(result), indent=2, ensure_ascii=False) + "\n"


def _sarif_rule(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.rule_id,
        "name": finding.title,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.mitigation or finding.title},
        "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "tags": ["security", "aws", "iam", "privilege-escalation"],
        },
    }


def _sarif_result(finding: Finding) -> dict[str, Any]:
    message = finding.message
    if finding.conditional:
        message = f"{message} [conditional]"
    return {
        "ruleId": finding.rule_id,
        "level": _SARIF_LEVEL[finding.severity],
        "message": {"text": message},
        "locations": [
            {
                "logicalLocations": [
                    {"fullyQualifiedName": finding.identity, "kind": "resource"}
                ]
            }
        ],
        "properties": {
            "severity": finding.severity,
            "conditional": finding.conditional,
            "evidence": list(finding.evidence),
            "witness": list(finding.witness),
            "mitigation": finding.mitigation,
        },
    }


def render_sarif(result: ScanResult) -> str:
    """Render a valid SARIF 2.1.0 log."""
    seen: set[str] = set()
    rules: list[dict[str, Any]] = []
    for finding in result.findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        rules.append(_sarif_rule(finding))

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": result.tool_version,
                        "organization": VENDOR,
                        "informationUri": HOMEPAGE,
                        "rules": rules,
                    }
                },
                "results": [_sarif_result(finding) for finding in result.findings],
                "properties": {
                    "source": result.source,
                    "summary": result.summary(),
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


_RENDERERS = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
}


def render(result: ScanResult, fmt: str) -> str:
    """Dispatch to the requested renderer."""
    return _RENDERERS[fmt](result)
