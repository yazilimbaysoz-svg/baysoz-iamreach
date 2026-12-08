"""Privilege-escalation rule catalogue and detection for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

Each rule encodes an AWS IAM privilege-escalation technique as the minimum set
of API actions that must be effectively granted.  The catalogue is grounded in
public research from Rhino Security Labs, DataDog's pathfinding.cloud and the
maintainers' own red-team notes.  Detection is purely offline: no AWS calls.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .evaluate import Evaluator
from .model import Finding, Identity, ScanInput

_SEVERITY_DOWNGRADE = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "info",
    "info": "info",
}


@dataclass(frozen=True, slots=True)
class Rule:
    """A single privilege-escalation technique."""

    id: str
    title: str
    severity: str
    requires: tuple[str, ...]
    description: str
    witness: tuple[str, ...]
    mitigation: str


CATALOG: tuple[Rule, ...] = (
    Rule(
        id="IAMREACH-PRIV-001",
        title="CreatePolicyVersion with a new administrative default",
        severity="high",
        requires=("iam:CreatePolicyVersion",),
        description=(
            "CreatePolicyVersion can write a new version of an existing policy "
            "and set it as default, turning a limited managed policy into admin."
        ),
        witness=(
            "Attach a new policy version granting Action:* to a policy already on {identity}.",
            "Set the new version as the default (SetAsDefault=true).",
            "The widened policy takes effect immediately for {identity}.",
        ),
        mitigation="Restrict iam:CreatePolicyVersion and require review of managed policy edits.",
    ),
    Rule(
        id="IAMREACH-PRIV-002",
        title="SetDefaultPolicyVersion to a pre-staged escalation version",
        severity="high",
        requires=("iam:SetDefaultPolicyVersion",),
        description=(
            "A dormant, over-privileged policy version can be made the active default, "
            "silently elevating the attached principal."
        ),
        witness=(
            "Identify a policy attached to {identity} with an over-privileged non-default version.",
            "Call SetDefaultPolicyVersion to activate it.",
        ),
        mitigation="Limit iam:SetDefaultPolicyVersion and audit managed policy version history.",
    ),
    Rule(
        id="IAMREACH-PRIV-003",
        title="AttachUserPolicy grants AdministratorAccess to the caller",
        severity="high",
        requires=("iam:AttachUserPolicy",),
        description="AttachUserPolicy can bind AdministratorAccess directly to the caller's user.",
        witness=(
            "Attach arn:aws:iam::aws:policy/AdministratorAccess to {identity}.",
            "The caller is now effectively an account administrator.",
        ),
        mitigation="Remove iam:AttachUserPolicy from non-administrative principals.",
    ),
    Rule(
        id="IAMREACH-PRIV-004",
        title="AttachGroupPolicy escalates a group to administrator",
        severity="high",
        requires=("iam:AttachGroupPolicy",),
        description="AttachGroupPolicy can grant admin to any group the caller belongs to.",
        witness=(
            "Attach an administrative managed policy to a group containing {identity}.",
        ),
        mitigation="Remove iam:AttachGroupPolicy from non-administrative principals.",
    ),
    Rule(
        id="IAMREACH-PRIV-005",
        title="AttachRolePolicy escalates an assumable role to administrator",
        severity="high",
        requires=("iam:AttachRolePolicy",),
        description="AttachRolePolicy can widen a role that the caller can then assume.",
        witness=(
            "Attach an administrative managed policy to a role trusted by {identity}.",
            "Assume the widened role to inherit administrator access.",
        ),
        mitigation="Restrict iam:AttachRolePolicy and review role trust relationships.",
    ),
    Rule(
        id="IAMREACH-PRIV-006",
        title="PutUserPolicy injects an inline administrative policy",
        severity="high",
        requires=("iam:PutUserPolicy",),
        description="PutUserPolicy can overwrite inline policies on the caller's user.",
        witness=(
            "Put an inline Allow *:* policy onto {identity}.",
        ),
        mitigation="Remove iam:PutUserPolicy from non-administrative principals.",
    ),
    Rule(
        id="IAMREACH-PRIV-007",
        title="PutGroupPolicy injects an inline administrative policy",
        severity="high",
        requires=("iam:PutGroupPolicy",),
        description="PutGroupPolicy can add inline admin to a group the caller belongs to.",
        witness=(
            "Put an inline Allow *:* policy onto a group containing {identity}.",
        ),
        mitigation="Remove iam:PutGroupPolicy from non-administrative principals.",
    ),
    Rule(
        id="IAMREACH-PRIV-008",
        title="PutRolePolicy injects an inline administrative policy",
        severity="high",
        requires=("iam:PutRolePolicy",),
        description="PutRolePolicy can widen a role trusted by the caller.",
        witness=(
            "Put an inline Allow *:* policy onto a role trusted by {identity}.",
            "Assume the role to exercise the new permissions.",
        ),
        mitigation="Remove iam:PutRolePolicy from non-administrative principals.",
    ),
    Rule(
        id="IAMREACH-PRIV-009",
        title="AddUserToGroup joins a highly privileged group",
        severity="high",
        requires=("iam:AddUserToGroup",),
        description="A caller can add a controlled user to an administrative group.",
        witness=(
            "Add a controlled user (or {identity}) to an administrator group.",
        ),
        mitigation="Restrict iam:AddUserToGroup and monitor group membership changes.",
    ),
    Rule(
        id="IAMREACH-PRIV-010",
        title="CreateAccessKey mints long-lived credentials for another user",
        severity="high",
        requires=("iam:CreateAccessKey",),
        description="CreateAccessKey can mint persistent access keys for a privileged user.",
        witness=(
            "Create an access key for a more privileged user than {identity}.",
            "Authenticate as that user with the new key.",
        ),
        mitigation="Restrict iam:CreateAccessKey and alert on key creation for other principals.",
    ),
    Rule(
        id="IAMREACH-PRIV-011",
        title="CreateLoginProfile sets a console password for another user",
        severity="high",
        requires=("iam:CreateLoginProfile",),
        description="CreateLoginProfile can create console credentials for a privileged user.",
        witness=(
            "Create a login profile for a more privileged user than {identity}.",
        ),
        mitigation="Restrict iam:CreateLoginProfile and alert on console credential creation.",
    ),
    Rule(
        id="IAMREACH-PRIV-012",
        title="UpdateLoginProfile resets a privileged user's console password",
        severity="high",
        requires=("iam:UpdateLoginProfile",),
        description="UpdateLoginProfile can take over another user's console credentials.",
        witness=(
            "Reset the console password of a more privileged user than {identity}.",
        ),
        mitigation="Restrict iam:UpdateLoginProfile and alert on password resets.",
    ),
    Rule(
        id="IAMREACH-PRIV-013",
        title="UpdateAssumeRolePolicy rewrites a role trust policy",
        severity="critical",
        requires=("iam:UpdateAssumeRolePolicy",),
        description=(
            "UpdateAssumeRolePolicy can add the caller to any role's trust policy, "
            "then assume it for a direct privilege jump."
        ),
        witness=(
            "Rewrite the trust policy of a privileged role to trust {identity}.",
            "Call sts:AssumeRole on the modified role.",
        ),
        mitigation="Restrict iam:UpdateAssumeRolePolicy to a break-glass administrator.",
    ),
    Rule(
        id="IAMREACH-PRIV-014",
        title="PassRole plus Lambda executes code as a privileged role",
        severity="critical",
        requires=("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
        description=(
            "Pass a privileged execution role to a new Lambda function and invoke it "
            "to run arbitrary API calls with that role's permissions."
        ),
        witness=(
            "lambda:CreateFunction on {identity} with a privileged role ARN.",
            "lambda:InvokeFunction to execute code under the privileged role.",
        ),
        mitigation="Constrain iam:PassRole with iam:PassedToService conditions and an allow-list.",
    ),
    Rule(
        id="IAMREACH-PRIV-015",
        title="PassRole plus EC2 RunInstances launches an instance with a privileged profile",
        severity="critical",
        requires=("iam:PassRole", "ec2:RunInstances"),
        description=(
            "Launch an EC2 instance with a privileged instance profile and read "
            "its credentials."
        ),
        witness=(
            "ec2:RunInstances on {identity} with a privileged instance profile.",
            "Retrieve the instance role credentials from the metadata service.",
        ),
        mitigation="Constrain iam:PassRole to ec2.amazonaws.com and specific role ARNs.",
    ),
    Rule(
        id="IAMREACH-PRIV-016",
        title="PassRole plus CloudFormation deploys resources as a privileged role",
        severity="critical",
        requires=("iam:PassRole", "cloudformation:CreateStack"),
        description="Create a stack that executes with a privileged service role.",
        witness=(
            "cloudformation:CreateStack on {identity} with a privileged role ARN.",
            "The stack creates a resource that exfiltrates the role's permissions.",
        ),
        mitigation="Constrain iam:PassRole to cloudformation.amazonaws.com and an allow-list.",
    ),
    Rule(
        id="IAMREACH-PRIV-017",
        title="PassRole plus Glue creates a development endpoint as a privileged role",
        severity="high",
        requires=("iam:PassRole", "glue:CreateDevEndpoint"),
        description="Create a Glue development endpoint that runs with a privileged role.",
        witness=(
            "glue:CreateDevEndpoint on {identity} with a privileged role ARN.",
        ),
        mitigation="Constrain iam:PassRole to glue.amazonaws.com and an allow-list.",
    ),
    Rule(
        id="IAMREACH-PRIV-018",
        title="PassRole plus ECS runs a task as a privileged role",
        severity="high",
        requires=("iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"),
        description="Register a task definition with a privileged task role and run it.",
        witness=(
            "ecs:RegisterTaskDefinition on {identity} with a privileged task role.",
            "ecs:RunTask to execute the workload under that role.",
        ),
        mitigation="Constrain iam:PassRole to ecs-tasks.amazonaws.com and an allow-list.",
    ),
    Rule(
        id="IAMREACH-PRIV-019",
        title="PassRole plus CodeBuild executes a build as a privileged role",
        severity="high",
        requires=("iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"),
        description="Create a CodeBuild project with a privileged service role and start a build.",
        witness=(
            "codebuild:CreateProject on {identity} with a privileged service role.",
            "codebuild:StartBuild to run arbitrary build commands under that role.",
        ),
        mitigation="Constrain iam:PassRole to codebuild.amazonaws.com and an allow-list.",
    ),
    Rule(
        id="IAMREACH-PRIV-020",
        title="UpdateFunctionCode alters a function that runs under a privileged role",
        severity="medium",
        requires=("lambda:UpdateFunctionCode",),
        description="Replace the code of an existing privileged Lambda function.",
        witness=(
            "lambda:UpdateFunctionCode on a function whose role is more privileged "
            "than {identity}.",
            "Invoke the function to run the replacement code.",
        ),
        mitigation="Restrict lambda:UpdateFunctionCode and review function execution roles.",
    ),
    Rule(
        id="IAMREACH-PRIV-021",
        title="SSM SendCommand executes commands on managed instances with roles",
        severity="medium",
        requires=("ssm:SendCommand",),
        description=(
            "Run commands on managed instances to obtain their instance-profile "
            "credentials."
        ),
        witness=(
            "ssm:SendCommand against an instance managed by {identity}.",
            "Read the instance metadata credentials from the target host.",
        ),
        mitigation="Restrict ssm:SendCommand and scope it to non-privileged instances.",
    ),
    Rule(
        id="IAMREACH-PRIV-022",
        title="CreatePolicy plus AttachUserPolicy forges and binds a new admin policy",
        severity="high",
        requires=("iam:CreatePolicy", "iam:AttachUserPolicy"),
        description="Create a new administrative policy and attach it to a controlled user.",
        witness=(
            "iam:CreatePolicy to author an Allow *:* managed policy.",
            "iam:AttachUserPolicy to bind it to {identity} or a controlled user.",
        ),
        mitigation="Restrict iam:CreatePolicy and iam:AttachUserPolicy together.",
    ),
    Rule(
        id="IAMREACH-PRIV-023",
        title="PassRole plus SageMaker creates a notebook with a privileged role",
        severity="high",
        requires=("iam:PassRole", "sagemaker:CreateNotebookInstance"),
        description="Create a SageMaker notebook instance that runs with a privileged role.",
        witness=(
            "sagemaker:CreateNotebookInstance on {identity} with a privileged role ARN.",
        ),
        mitigation="Constrain iam:PassRole to sagemaker.amazonaws.com and an allow-list.",
    ),
    Rule(
        id="IAMREACH-PRIV-024",
        title="PassRole plus DataPipeline runs a pipeline as a privileged role",
        severity="high",
        requires=(
            "iam:PassRole",
            "datapipeline:CreatePipeline",
            "datapipeline:PutPipelineDefinition",
        ),
        description="Create a Data Pipeline that executes with a privileged role.",
        witness=(
            "datapipeline:CreatePipeline on {identity} with a privileged role.",
            "datapipeline:PutPipelineDefinition to run code under that role.",
        ),
        mitigation="Constrain iam:PassRole to datapipeline.amazonaws.com and an allow-list.",
    ),
)

ADMIN_RULE = Rule(
    id="IAMREACH-ADMIN-001",
    title="Effective full administrator (Action:* on Resource:*)",
    severity="critical",
    requires=("*",),
    description=(
        "An unconditional Allow of Action:* on Resource:* with no effective "
        "permissions boundary or SCP constraint grants full account control."
    ),
    witness=(
        "{identity} can call any AWS API on any resource.",
        "This includes iam:*, organizations:* and account-level break-glass actions.",
    ),
    mitigation="Replace wildcard admin with scoped, least-privilege policies.",
)


def required_actions() -> tuple[str, ...]:
    """Every concrete action the catalogue inspects, for ``explain`` output."""
    actions: list[str] = []
    for rule in CATALOG:
        for action in rule.requires:
            if action != "*" and action not in actions:
                actions.append(action)
    return tuple(actions)


def _downgrade(severity: str) -> str:
    return _SEVERITY_DOWNGRADE.get(severity, severity)


def _detect_admin(
    identity: Identity,
    evaluator: Evaluator,
    context: Mapping[str, Any] | None,
) -> list[Finding]:
    grant = evaluator.has_full_admin(identity, context)
    if grant is None:
        return []
    severity = _downgrade(ADMIN_RULE.severity) if grant.conditional else ADMIN_RULE.severity
    message = f"{identity.name} holds an effective wildcard administrator grant"
    if grant.conditional:
        message += " (gated by a condition that was not fully resolvable)"
    return [
        Finding(
            rule_id=ADMIN_RULE.id,
            title=ADMIN_RULE.title,
            severity=severity,
            message=message,
            identity=identity.name,
            evidence=grant.grants,
            witness=tuple(step.format(identity=identity.name) for step in ADMIN_RULE.witness),
            conditional=grant.conditional,
            mitigation=ADMIN_RULE.mitigation,
        )
    ]


def _detect_rule(
    identity: Identity,
    rule: Rule,
    evaluator: Evaluator,
    context: Mapping[str, Any] | None,
) -> Finding | None:
    evidence: list[str] = []
    conditional = False
    for action in rule.requires:
        grant = evaluator.allows_any(identity, action, context)
        if not grant.allowed:
            return None
        conditional = conditional or grant.conditional
        for label in grant.grants:
            evidence.append(f"{action} <- {label}")
    severity = _downgrade(rule.severity) if conditional else rule.severity
    message = f"{identity.name} can perform {', '.join(rule.requires)}"
    if conditional:
        message += " (conditional grant)"
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=severity,
        message=message,
        identity=identity.name,
        evidence=tuple(evidence),
        witness=tuple(step.format(identity=identity.name) for step in rule.witness),
        conditional=conditional,
        mitigation=rule.mitigation,
    )


def detect(
    scan: ScanInput,
    evaluator: Evaluator,
    context: Mapping[str, Any] | None = None,
) -> list[Finding]:
    """Return every privilege-escalation finding across all identities."""
    findings: list[Finding] = []
    for identity in scan.identities:
        findings.extend(_detect_admin(identity, evaluator, context))
        for rule in CATALOG:
            finding = _detect_rule(identity, rule, evaluator, context)
            if finding is not None:
                findings.append(finding)
    return findings
