"""Effective-permission evaluation for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

The evaluator implements the IAM decision skeleton that security reviews care
about: explicit deny wins, permissions boundaries and service control policies
constrain grants, group policies contribute, and resource policies may grant
access directly.  Two entry points are exposed:

* :meth:`Evaluator.evaluate_action` — precise ``(action, resource)`` decision.
* :meth:`Evaluator.allows_any` — "can this identity perform the action on some
  resource?" which is what escalation rules need.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .matching import action_matches, arn_matches, check_conditions
from .model import Identity, ScanInput, Statement


@dataclass(frozen=True, slots=True)
class Decision:
    """Result of an exact action/resource evaluation."""

    allowed: bool
    reason: str
    grants: tuple[str, ...] = ()
    deny: str | None = None
    conditional: bool = False


@dataclass(frozen=True, slots=True)
class Grant:
    """Result of an "on some resource" evaluation used by escalation rules."""

    allowed: bool
    reason: str
    grants: tuple[str, ...] = ()
    conditional: bool = False


def _label(prefix: str, index: int, statement: Statement) -> str:
    sid = statement.sid or f"Stmt{index}"
    return f"{prefix}[{index}]:{sid}"


def _stmt_action(statement: Statement, action: str) -> bool:
    if statement.actions is not None:
        return any(action_matches(pattern, action) for pattern in statement.actions)
    if statement.not_actions is not None:
        return not any(action_matches(pattern, action) for pattern in statement.not_actions)
    return False


def _stmt_resource(statement: Statement, resource: str) -> bool:
    if statement.resources is not None:
        return any(arn_matches(pattern, resource) for pattern in statement.resources)
    if statement.not_resources is not None:
        return not any(arn_matches(pattern, resource) for pattern in statement.not_resources)
    return True


def _stmt_any_resource(statement: Statement) -> bool:
    if statement.not_resources is not None:
        return True
    if statement.resources is not None:
        return len(statement.resources) > 0
    return True


def _grants_all_actions(statement: Statement) -> bool:
    return statement.actions is not None and "*" in statement.actions


def _grants_all_resources(statement: Statement) -> bool:
    if statement.resources is None:
        return True
    return "*" in statement.resources


def _principal_matches(statement: Statement, identity: Identity) -> bool:
    if statement.principals is None:
        return True
    account_root = f"arn:aws:iam::{identity.account}:root"
    for principal in statement.principals:
        if principal == "*":
            return True
        if principal == identity.arn:
            return True
        if principal == account_root:
            return True
        if principal == identity.account:
            return True
        if arn_matches(principal, identity.arn):
            return True
    return False


class Evaluator:
    """Stateless decision engine over a parsed :class:`ScanInput`."""

    def __init__(self, scan: ScanInput) -> None:
        self.scan = scan

    def _identity_sources(self, identity: Identity) -> list[tuple[str, Statement]]:
        sources: list[tuple[str, Statement]] = []
        for policy_index, policy in enumerate(identity.policies):
            for stmt_index, statement in enumerate(policy.statements):
                sources.append(
                    (_label(f"identity:{identity.name}:policy{policy_index}",
                            stmt_index, statement), statement)
                )
        for group_name in identity.groups:
            group = self.scan.groups[group_name]
            for policy_index, policy in enumerate(group.policies):
                for stmt_index, statement in enumerate(policy.statements):
                    sources.append(
                        (_label(f"group:{group_name}:policy{policy_index}",
                                stmt_index, statement), statement)
                    )
        return sources

    def _boundary_sources(self, identity: Identity) -> list[tuple[str, Statement]]:
        if identity.boundary is None:
            return []
        return [
            (_label(f"boundary:{identity.name}", index, statement), statement)
            for index, statement in enumerate(identity.boundary.statements)
        ]

    def _scp_sources(self) -> list[tuple[str, Statement]]:
        sources: list[tuple[str, Statement]] = []
        for policy_index, policy in enumerate(self.scan.scps):
            for stmt_index, statement in enumerate(policy.statements):
                sources.append(
                    (_label(f"scp:{policy_index}", stmt_index, statement), statement)
                )
        return sources

    def _deny(self, sources: Iterable[tuple[str, Statement]], action: str,
              resource: str, context: Mapping[str, Any] | None,
              any_resource: bool) -> tuple[str, bool] | None:
        for label, statement in sources:
            if statement.effect != "Deny":
                continue
            if not _stmt_action(statement, action):
                continue
            resource_ok = (
                _stmt_any_resource(statement) if any_resource
                else _stmt_resource(statement, resource)
            )
            if not resource_ok:
                continue
            result = check_conditions(statement.conditions, context)
            if result.satisfied:
                return label, not result.decidable
        return None

    def evaluate_action(
        self,
        identity: Identity,
        action: str,
        resource: str = "*",
        context: Mapping[str, Any] | None = None,
    ) -> Decision:
        """Return the effective decision for ``identity`` performing ``action``."""
        identity_sources = self._identity_sources(identity)
        boundary_sources = self._boundary_sources(identity)
        scp_sources = self._scp_sources()

        deny = self._deny(
            (*identity_sources, *boundary_sources, *scp_sources),
            action, resource, context, any_resource=False,
        )
        if deny is not None:
            label, conditional = deny
            return Decision(False, "explicit-deny", (), label, conditional)

        if resource != "*":
            for resource_policy in self.scan.resource_policies:
                if not arn_matches(resource_policy.resource, resource):
                    continue
                for index, statement in enumerate(resource_policy.policy.statements):
                    if statement.effect != "Deny":
                        continue
                    if not _stmt_action(statement, action):
                        continue
                    if not _stmt_resource(statement, resource):
                        continue
                    result = check_conditions(statement.conditions, context)
                    if result.satisfied:
                        label = _label(f"resource:{resource_policy.resource}", index,
                                       statement)
                        return Decision(False, "explicit-deny", (), label,
                                        not result.decidable)

        grants: list[str] = []
        conditional = False
        for label, statement in identity_sources:
            if statement.effect != "Allow":
                continue
            if not _stmt_action(statement, action):
                continue
            if not _stmt_resource(statement, resource):
                continue
            result = check_conditions(statement.conditions, context)
            if result.satisfied:
                grants.append(label)
                conditional = conditional or not result.decidable

        if resource != "*":
            for resource_policy in self.scan.resource_policies:
                if not arn_matches(resource_policy.resource, resource):
                    continue
                for index, statement in enumerate(resource_policy.policy.statements):
                    if statement.effect != "Allow":
                        continue
                    if not _stmt_action(statement, action):
                        continue
                    if not _stmt_resource(statement, resource):
                        continue
                    if not _principal_matches(statement, identity):
                        continue
                    result = check_conditions(statement.conditions, context)
                    if result.satisfied:
                        grants.append(
                            _label(f"resource:{resource_policy.resource}", index, statement)
                        )
                        conditional = conditional or not result.decidable

        if not grants:
            return Decision(False, "implicit-deny", (), None, conditional)

        if identity.boundary is not None:
            boundary_grants = self._allow(boundary_sources, action, resource, context)
            if not boundary_grants:
                return Decision(False, "boundary", tuple(grants), None, conditional)

        if self.scan.scps:
            scp_grants = self._allow(scp_sources, action, resource, context)
            if not scp_grants:
                return Decision(False, "scp", tuple(grants), None, conditional)

        return Decision(True, "allow", tuple(grants), None, conditional)

    def _allow(self, sources: Iterable[tuple[str, Statement]], action: str,
               resource: str, context: Mapping[str, Any] | None) -> list[str]:
        labels: list[str] = []
        for label, statement in sources:
            if statement.effect != "Allow":
                continue
            if not _stmt_action(statement, action):
                continue
            if not _stmt_resource(statement, resource):
                continue
            result = check_conditions(statement.conditions, context)
            if result.satisfied:
                labels.append(label)
        return labels

    def allows_any(
        self,
        identity: Identity,
        action: str,
        context: Mapping[str, Any] | None = None,
    ) -> Grant:
        """Return whether ``identity`` may perform ``action`` on any resource."""
        identity_sources = self._identity_sources(identity)
        boundary_sources = self._boundary_sources(identity)
        scp_sources = self._scp_sources()

        deny = self._deny(
            (*identity_sources, *boundary_sources, *scp_sources),
            action, "*", context, any_resource=True,
        )
        if deny is not None:
            label, conditional = deny
            return Grant(False, "explicit-deny", (), conditional)

        grants: list[str] = []
        conditional = False
        for label, statement in identity_sources:
            if statement.effect != "Allow":
                continue
            if not _stmt_action(statement, action):
                continue
            if not _stmt_any_resource(statement):
                continue
            result = check_conditions(statement.conditions, context)
            if result.satisfied:
                grants.append(label)
                conditional = conditional or not result.decidable

        if not grants:
            return Grant(False, "implicit-deny", (), conditional)

        if identity.boundary is not None:
            if not self._allow_any(boundary_sources, action, context):
                return Grant(False, "boundary", tuple(grants), conditional)

        if self.scan.scps:
            if not self._allow_any(scp_sources, action, context):
                return Grant(False, "scp", tuple(grants), conditional)

        return Grant(True, "allow", tuple(grants), conditional)

    def _allow_any(self, sources: Iterable[tuple[str, Statement]], action: str,
                   context: Mapping[str, Any] | None) -> bool:
        for _, statement in sources:
            if statement.effect != "Allow":
                continue
            if not _stmt_action(statement, action):
                continue
            if not _stmt_any_resource(statement):
                continue
            if check_conditions(statement.conditions, context).satisfied:
                return True
        return False

    def has_full_admin(
        self,
        identity: Identity,
        context: Mapping[str, Any] | None = None,
    ) -> Grant | None:
        """Detect an effective ``Action:*`` / ``Resource:*`` grant."""
        identity_sources = self._identity_sources(identity)
        boundary_sources = self._boundary_sources(identity)
        scp_sources = self._scp_sources()

        for _, statement in (*identity_sources, *boundary_sources, *scp_sources):
            if statement.effect != "Deny":
                continue
            if _grants_all_actions(statement) and _grants_all_resources(statement):
                if check_conditions(statement.conditions, context).satisfied:
                    return None

        grant: Grant | None = None
        for label, statement in identity_sources:
            if statement.effect != "Allow":
                continue
            if not (_grants_all_actions(statement) and _grants_all_resources(statement)):
                continue
            result = check_conditions(statement.conditions, context)
            if not result.satisfied:
                continue
            if identity.boundary is not None and not self._allows_everything(boundary_sources):
                continue
            if self.scan.scps and not self._allows_everything(scp_sources):
                continue
            grant = Grant(True, "allow", (label,), not result.decidable)
            break
        return grant

    def _allows_everything(self, sources: Iterable[tuple[str, Statement]]) -> bool:
        for _, statement in sources:
            if statement.effect != "Allow":
                continue
            if _grants_all_actions(statement) and _grants_all_resources(statement):
                return True
        return False
