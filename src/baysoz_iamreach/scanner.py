"""Scan orchestration for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import __version__
from .escalation import detect
from .evaluate import Evaluator
from .model import SEVERITY_RANK, ScanInput, ScanResult
from .trust import analyze


def run_scan(
    scan: ScanInput,
    context: Mapping[str, Any] | None = None,
) -> ScanResult:
    """Run escalation and trust analysis and return a deterministically ordered result."""
    evaluator = Evaluator(scan)
    findings = [*detect(scan, evaluator, context), *analyze(scan)]
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.identity))
    return ScanResult(
        source=scan.source,
        tool_version=__version__,
        identities=len(scan.identities),
        findings=tuple(findings),
    )


def threshold_failed(result: ScanResult, fail_on: str) -> bool:
    """Return True when any finding meets or exceeds the ``fail_on`` severity."""
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK[finding.severity] >= threshold for finding in result.findings)
