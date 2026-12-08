"""Trust-relationship and resource-policy analysis for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

Focuses on the confused-deputy and identity-federation classes that dominate
cloud red-team engagements in 2026:

* ``Principal: "*"`` trust on ``sts:AssumeRole``.
* GitHub Actions OIDC ``sub`` claims that are broader than a single repository
  or branch (``repo:org/*``, ``repo:org/repo:*``, ``*``).
* Missing or wildcard OIDC ``aud`` restrictions.
* Cross-account root trust without an ``ExternalId``/``aws:PrincipalArn`` guard.
* Dangerous ``NotPrincipal`` usage and wildcard resource-based policies.
"""

from __future__ import annotations

from .matching import action_matches
from .model import Finding, Identity, ScanInput, Statement

_OIDC_PROVIDER_HINTS = (
    "githubusercontent",
    "oidc",
    "auth0",
    "okta",
    "cognito",
    "googleapis",
)

_EXTERNAL_GUARD_KEYS = ("sts:externalid", "aws:principalarn", "aws:sourceaccount",
                        "aws:sourcearn")


_ASSUME_ACTIONS = (
    "sts:AssumeRole",
    "sts:AssumeRoleWithWebIdentity",
    "sts:AssumeRoleWithSAML",
)


def _is_assume_role(statement: Statement) -> bool:
    if statement.actions is None:
        return True
    return any(
        action_matches(pattern, assume)
        for pattern in statement.actions
        for assume in _ASSUME_ACTIONS
    )


def _condition_keys(statement: Statement) -> list[str]:
    keys: list[str] = []
    for pairs in statement.conditions.values():
        keys.extend(pairs.keys())
    return [key.lower() for key in keys]


def _account_from_root_arn(value: str) -> str | None:
    prefix = "arn:aws:iam::"
    if value.startswith(prefix) and value.endswith(":root"):
        account = value[len(prefix): -len(":root")]
        if account.isdigit() and len(account) == 12:
            return account
    return None


def _github_subject_breadth(value: str) -> str | None:
    """Classify how broad a GitHub OIDC ``sub`` pattern is, if broad at all."""
    if value == "*":
        return "critical"
    if not value.startswith("repo:"):
        return "high" if "*" in value or "?" in value else None
    remainder = value[len("repo:"):]
    repository, _, tail = remainder.partition(":")
    if "*" in repository or "?" in repository:
        return "critical" if repository.strip() in ("*", "?") else "high"
    if "*" in tail or "?" in tail:
        return "medium"
    return None


def _oidc_findings(identity: Identity, statement: Statement) -> list[Finding]:
    findings: list[Finding] = []
    sub_pairs: list[tuple[str, tuple[str, ...]]] = []
    aud_pairs: list[tuple[str, tuple[str, ...]]] = []
    for _operator, pairs in statement.conditions.items():
        for key, values in pairs.items():
            lowered = key.lower()
            if lowered.endswith(":sub") or lowered == "sub":
                sub_pairs.append((key, values))
            if lowered.endswith(":aud") or lowered == "aud":
                aud_pairs.append((key, values))

    is_oidc = any(
        any(hint in key.lower() for hint in _OIDC_PROVIDER_HINTS) for key, _ in sub_pairs
    ) or any(
        any(hint in key.lower() for hint in _OIDC_PROVIDER_HINTS) for key, _ in aud_pairs
    )
    if not is_oidc and not sub_pairs:
        return findings

    worst: str | None = None
    evidence: list[str] = []
    for key, values in sub_pairs:
        for value in values:
            level = _github_subject_breadth(value)
            if level is None:
                continue
            evidence.append(f"{key} = {value}")
            if worst is None or _rank(level) > _rank(worst):
                worst = level

    if worst is not None:
        findings.append(
            Finding(
                rule_id="IAMREACH-TRUST-002",
                title="Overly broad OIDC subject condition",
                severity=worst,
                message=(
                    f"role {identity.name} trusts an OIDC subject pattern that spans "
                    "multiple repositories or refs"
                ),
                identity=identity.name,
                evidence=tuple(evidence),
                witness=(
                    "Any workload able to obtain a matching token can assume "
                    f"{identity.name} without further restrictions.",
                ),
                mitigation=(
                    "Pin the OIDC sub claim to exact repo:OWNER/REPO:ref/environment "
                    "values and require aud=sts.amazonaws.com."
                ),
            )
        )

    if not aud_pairs:
        findings.append(
            Finding(
                rule_id="IAMREACH-TRUST-003",
                title="OIDC trust missing audience restriction",
                severity="medium",
                message=f"role {identity.name} does not constrain the OIDC audience claim",
                identity=identity.name,
                evidence=tuple(f"{key} = {value}" for key, values in sub_pairs for value in values),
                witness=(
                    "A token issued for a different audience could be replayed against "
                    f"{identity.name}.",
                ),
                mitigation="Require a StringEquals condition on the audience claim.",
            )
        )
    else:
        wildcard_aud = [
            f"{key} = {value}"
            for key, values in aud_pairs
            for value in values
            if value in ("*", "") or value.endswith("*")
        ]
        if wildcard_aud:
            findings.append(
                Finding(
                    rule_id="IAMREACH-TRUST-004",
                    title="OIDC audience restriction is a wildcard",
                    severity="high",
                    message=f"role {identity.name} accepts an unbounded OIDC audience",
                    identity=identity.name,
                    evidence=tuple(wildcard_aud),
                    witness=(
                        f"Tokens minted for unrelated audiences may assume {identity.name}.",
                    ),
                    mitigation="Pin the audience claim to sts.amazonaws.com exactly.",
                )
            )
    return findings


def _rank(severity: str) -> int:
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    return order.get(severity, 0)


def _role_findings(identity: Identity) -> list[Finding]:
    if identity.trust is None:
        return []
    findings: list[Finding] = []
    for statement in identity.trust.statements:
        if statement.effect != "Allow":
            continue
        if not _is_assume_role(statement):
            continue

        principals = statement.principals or ()
        if any(principal == "*" for principal in principals):
            severity = "high" if statement.conditions else "critical"
            findings.append(
                Finding(
                    rule_id="IAMREACH-TRUST-001",
                    title="Wildcard principal in role trust policy",
                    severity=severity,
                    message=f"role {identity.name} allows any principal to assume it",
                    identity=identity.name,
                    evidence=("Principal = *",),
                    witness=(
                        f"Any AWS principal may call sts:AssumeRole on {identity.name}.",
                    ),
                    mitigation=(
                        "Replace Principal:* with explicit account/role ARNs and "
                        "confused-deputy guards."
                    ),
                )
            )

        if statement.not_principals is not None:
            findings.append(
                Finding(
                    rule_id="IAMREACH-TRUST-005",
                    title="NotPrincipal used in an assume-role trust policy",
                    severity="high",
                    message=(
                        f"role {identity.name} uses NotPrincipal, whose deny-by-exclusion "
                        "semantics are error-prone and can be bypassed"
                    ),
                    identity=identity.name,
                    evidence=tuple(f"NotPrincipal includes {value}"
                                   for value in statement.not_principals),
                    witness=(
                        "Excluded principal sets are easy to expand by accident, "
                        f"widening access to {identity.name}.",
                    ),
                    mitigation=(
                        "Use explicit Principal and Deny statements instead of NotPrincipal."
                    ),
                )
            )

        guard_keys = set(_condition_keys(statement))
        has_guard = any(key in guard_keys for key in _EXTERNAL_GUARD_KEYS)
        for principal in principals:
            account = _account_from_root_arn(principal)
            if account is None or account == identity.account:
                continue
            if has_guard:
                continue
            findings.append(
                Finding(
                    rule_id="IAMREACH-TRUST-006",
                    title="Cross-account root trust without an external guard",
                    severity="medium",
                    message=(
                        f"role {identity.name} trusts account {account} at the root "
                        "without an ExternalId or aws:PrincipalArn condition"
                    ),
                    identity=identity.name,
                    evidence=(f"Principal = {principal}",),
                    witness=(
                        f"Any principal in account {account} with sts:AssumeRole could "
                        f"assume {identity.name} (confused deputy).",
                    ),
                    mitigation="Require sts:ExternalId or aws:PrincipalArn conditions.",
                )
            )

        findings.extend(_oidc_findings(identity, statement))
    return findings


def _resource_findings(scan: ScanInput) -> list[Finding]:
    findings: list[Finding] = []
    for resource_policy in scan.resource_policies:
        for statement in resource_policy.policy.statements:
            if statement.effect != "Allow":
                continue
            principals = statement.principals or ()
            if any(principal == "*" for principal in principals):
                severity = "high" if statement.conditions else "critical"
                findings.append(
                    Finding(
                        rule_id="IAMREACH-RSPOL-001",
                        title="Wildcard principal in resource-based policy",
                        severity=severity,
                        message=(
                            f"resource policy on {resource_policy.resource} allows any principal"
                        ),
                        identity=resource_policy.resource,
                        evidence=("Principal = *",),
                        witness=(
                            f"Any principal may access {resource_policy.resource}.",
                        ),
                        mitigation=(
                            "Scope principals to specific accounts/roles and add "
                            "aws:PrincipalArn conditions."
                        ),
                    )
                )
    return findings


def analyze(scan: ScanInput) -> list[Finding]:
    """Return all trust and resource-policy findings for the scan document."""
    findings: list[Finding] = []
    for identity in scan.identities:
        findings.extend(_role_findings(identity))
    findings.extend(_resource_findings(scan))
    return findings
