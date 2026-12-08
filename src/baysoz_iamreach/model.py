"""Immutable data model for baysoz-iamreach — Baysöz Labs <baysozlabs@proton.me>.

The model is deliberately plain: IAM policy documents are normalised into frozen
dataclasses so evaluation is purely functional and deterministic.  No network,
no clock and no randomness participate in a scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK: Mapping[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

# Conditions are normalised to: operator -> key -> tuple of expected strings.
ConditionMap = Mapping[str, Mapping[str, tuple[str, ...]]]


@dataclass(frozen=True, slots=True)
class Statement:
    """A single normalised IAM policy statement."""

    effect: str
    actions: tuple[str, ...] | None = None
    not_actions: tuple[str, ...] | None = None
    resources: tuple[str, ...] | None = None
    not_resources: tuple[str, ...] | None = None
    principals: tuple[str, ...] | None = None
    not_principals: tuple[str, ...] | None = None
    conditions: ConditionMap = field(default_factory=dict)
    sid: str | None = None


@dataclass(frozen=True, slots=True)
class Policy:
    """A normalised IAM policy document."""

    statements: tuple[Statement, ...]
    version: str | None = None


@dataclass(frozen=True, slots=True)
class Identity:
    """An IAM user or role together with its attached policy material."""

    name: str
    kind: str
    account: str
    arn: str
    groups: tuple[str, ...] = ()
    policies: tuple[Policy, ...] = ()
    boundary: Policy | None = None
    trust: Policy | None = None


@dataclass(frozen=True, slots=True)
class Group:
    """An IAM group that can contribute allow/deny statements to members."""

    name: str
    account: str
    policies: tuple[Policy, ...] = ()


@dataclass(frozen=True, slots=True)
class ResourcePolicy:
    """A resource-based policy attached to a concrete resource ARN pattern."""

    resource: str
    policy: Policy


@dataclass(frozen=True, slots=True)
class ScanInput:
    """The fully parsed scan document."""

    source: str
    identities: tuple[Identity, ...]
    groups: Mapping[str, Group]
    scps: tuple[Policy, ...] = ()
    resource_policies: tuple[ResourcePolicy, ...] = ()


@dataclass(frozen=True, slots=True)
class Finding:
    """A single deterministic result emitted by the oracle."""

    rule_id: str
    title: str
    severity: str
    message: str
    identity: str
    evidence: tuple[str, ...] = ()
    witness: tuple[str, ...] = ()
    conditional: bool = False
    mitigation: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "message": self.message,
            "identity": self.identity,
            "conditional": self.conditional,
            "evidence": list(self.evidence),
            "witness": list(self.witness),
            "mitigation": self.mitigation,
        }


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Aggregate result returned by the engine and rendered by reporters."""

    source: str
    tool_version: str
    identities: int
    findings: tuple[Finding, ...]

    def summary(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        counts["total"] = len(self.findings)
        return counts

    def highest_rank(self) -> int:
        return max((SEVERITY_RANK[f.severity] for f in self.findings), default=-1)
