"""IAM policy and scan-document parsing for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

Parsing is strict and fail-closed: unknown shapes, wrong ``Effect`` values and
contradictory ``Action``/``NotAction`` pairs raise :class:`PolicyError` instead
of being silently ignored.
"""

from __future__ import annotations

from typing import Any

from .errors import InputError, PolicyError
from .model import (
    Group,
    Identity,
    Policy,
    ResourcePolicy,
    ScanInput,
    Statement,
)

_VALID_EFFECTS = {"Allow", "Deny"}


def _string_tuple(value: Any, path: str, field: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        result: list[str] = []
        for index, item in enumerate(value):
            if not isinstance(item, str):
                raise PolicyError(path, f"{field}[{index}] must be a string")
            result.append(item)
        if not result:
            raise PolicyError(path, f"{field} must not be empty")
        return tuple(result)
    raise PolicyError(path, f"{field} must be a string or list of strings")


def _parse_conditions(value: Any, path: str) -> dict[str, dict[str, tuple[str, ...]]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(path, "Condition must be an object")
    parsed: dict[str, dict[str, tuple[str, ...]]] = {}
    for operator, pairs in value.items():
        if not isinstance(operator, str) or not isinstance(pairs, dict):
            raise PolicyError(path, "Condition operators must map to objects")
        normalised: dict[str, tuple[str, ...]] = {}
        for key, raw in pairs.items():
            if not isinstance(key, str):
                raise PolicyError(path, "Condition keys must be strings")
            if isinstance(raw, (list, tuple)):
                normalised[key] = tuple(str(item) for item in raw)
            elif isinstance(raw, (str, int, float, bool)):
                normalised[key] = (str(raw),)
            else:
                raise PolicyError(path, f"Condition {operator}.{key} has unsupported value type")
        parsed[operator] = normalised
    return parsed


def _parse_statement(raw: Any, path: str) -> Statement:
    if not isinstance(raw, dict):
        raise PolicyError(path, "each Statement must be an object")

    effect = raw.get("Effect")
    if effect not in _VALID_EFFECTS:
        raise PolicyError(path, "Effect must be exactly 'Allow' or 'Deny'")

    actions = raw.get("Action")
    not_actions = raw.get("NotAction")
    if actions is not None and not_actions is not None:
        raise PolicyError(path, "declare Action or NotAction, never both")
    if actions is None and not_actions is None:
        raise PolicyError(path, "missing Action/NotAction")

    resources = raw.get("Resource")
    not_resources = raw.get("NotResource")
    if resources is not None and not_resources is not None:
        raise PolicyError(path, "declare Resource or NotResource, never both")

    principals = raw.get("Principal")
    not_principals = raw.get("NotPrincipal")
    if principals is not None and not_principals is not None:
        raise PolicyError(path, "declare Principal or NotPrincipal, never both")

    sid = raw.get("Sid")
    if sid is not None and not isinstance(sid, str):
        raise PolicyError(path, "Sid must be a string")

    return Statement(
        effect=effect,
        actions=_string_tuple(actions, path, "Action") if actions is not None else None,
        not_actions=(
            _string_tuple(not_actions, path, "NotAction") if not_actions is not None else None
        ),
        resources=(
            _string_tuple(resources, path, "Resource") if resources is not None else None
        ),
        not_resources=(
            _string_tuple(not_resources, path, "NotResource")
            if not_resources is not None
            else None
        ),
        principals=(
            _flatten_principal(principals, path) if principals is not None else None
        ),
        not_principals=(
            _flatten_principal(not_principals, path) if not_principals is not None else None
        ),
        conditions=_parse_conditions(raw.get("Condition"), path),
        sid=sid,
    )


def _flatten_principal(value: Any, path: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, dict):
        collected: list[str] = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise PolicyError(path, "Principal keys must be strings")
            collected.extend(_string_tuple(item, path, f"Principal.{key}"))
        if not collected:
            raise PolicyError(path, "Principal must not be empty")
        return tuple(collected)
    if isinstance(value, (list, tuple)):
        return _string_tuple(value, path, "Principal")
    raise PolicyError(path, "Principal must be a string, object or list")


def parse_policy(raw: Any, path: str = "policy") -> Policy:
    """Normalise a single IAM policy document."""
    if not isinstance(raw, dict):
        raise PolicyError(path, "policy document must be an object")
    statements_raw = raw.get("Statement")
    if statements_raw is None:
        raise PolicyError(path, "missing Statement")
    if isinstance(statements_raw, dict):
        statements = (statements_raw,)
    elif isinstance(statements_raw, list):
        statements = tuple(statements_raw)
    else:
        raise PolicyError(path, "Statement must be an object or list")
    if not statements:
        raise PolicyError(path, "Statement must not be empty")

    version = raw.get("Version")
    if version is not None and not isinstance(version, str):
        raise PolicyError(path, "Version must be a string")

    parsed = tuple(
        _parse_statement(item, f"{path}.Statement[{index}]")
        for index, item in enumerate(statements)
    )
    return Policy(statements=parsed, version=version)


def _policy_list(raw: Any, path: str) -> tuple[Policy, ...]:
    if raw is None:
        return ()
    if isinstance(raw, dict):
        return (parse_policy(raw, path),)
    if isinstance(raw, list):
        return tuple(
            parse_policy(item, f"{path}[{index}]") for index, item in enumerate(raw)
        )
    raise InputError(f"{path}: expected a policy object or list of policies")


def _accounts(raw: Any) -> str:
    if isinstance(raw, bool):
        raise InputError("account must be a string of digits")
    if isinstance(raw, (str, int)):
        text = str(raw)
        if text.isdigit() and len(text) == 12:
            return text
        raise InputError(f"account {text!r} must be a 12-digit AWS account id")
    raise InputError("account must be a 12-digit AWS account id")


def _derive_arn(kind: str, account: str, name: str) -> str:
    prefix = "user" if kind == "user" else "role"
    return f"arn:aws:iam::{account}:{prefix}/{name}"


def _parse_identity(raw: Any, path: str) -> Identity:
    if not isinstance(raw, dict):
        raise InputError(f"{path}: identity must be an object")
    name = raw.get("name")
    if not isinstance(name, str) or not name:
        raise InputError(f"{path}: identity.name is required")
    kind = raw.get("type", "user")
    if kind not in ("user", "role"):
        raise InputError(f"{path}: identity.type must be 'user' or 'role'")
    account = _accounts(raw.get("account"))
    arn = raw.get("arn") or _derive_arn(kind, account, name)
    if not isinstance(arn, str) or not arn.startswith("arn:aws:iam::"):
        raise InputError(f"{path}: identity.arn is not a valid IAM ARN")

    groups_raw = raw.get("groups") or []
    if not isinstance(groups_raw, list) or not all(isinstance(g, str) for g in groups_raw):
        raise InputError(f"{path}: identity.groups must be a list of group names")

    policies = _policy_list(
        raw.get("policies", raw.get("identity_policies")), f"{path}.policies"
    )
    boundary_raw = raw.get("boundary")
    boundary = parse_policy(boundary_raw, f"{path}.boundary") if boundary_raw else None
    trust_raw = raw.get("trust_policy")
    trust = parse_policy(trust_raw, f"{path}.trust_policy") if trust_raw else None

    return Identity(
        name=name,
        kind=kind,
        account=account,
        arn=arn,
        groups=tuple(groups_raw),
        policies=policies,
        boundary=boundary,
        trust=trust,
    )


def _parse_group(raw: Any, path: str) -> Group:
    if not isinstance(raw, dict):
        raise InputError(f"{path}: group must be an object")
    name = raw.get("name")
    if not isinstance(name, str) or not name:
        raise InputError(f"{path}: group.name is required")
    account = _accounts(raw.get("account", "000000000000"))
    policies = _policy_list(
        raw.get("policies", raw.get("identity_policies")), f"{path}.policies"
    )
    return Group(name=name, account=account, policies=policies)


def parse_scan_input(raw: Any, source: str = "<memory>") -> ScanInput:
    """Parse the top-level scan document into a :class:`ScanInput`."""
    if not isinstance(raw, dict):
        raise InputError("scan document must be a JSON object")
    if "identities" not in raw:
        raise InputError("scan document must contain an 'identities' list")
    identities_raw = raw.get("identities")
    if not isinstance(identities_raw, list):
        raise InputError("'identities' must be a list")
    identities = tuple(
        _parse_identity(item, f"identities[{index}]")
        for index, item in enumerate(identities_raw)
    )

    groups_raw = raw.get("groups") or []
    if not isinstance(groups_raw, list):
        raise InputError("'groups' must be a list")
    groups: dict[str, Group] = {}
    for index, item in enumerate(groups_raw):
        group = _parse_group(item, f"groups[{index}]")
        if group.name in groups:
            raise InputError(f"duplicate group name {group.name!r}")
        groups[group.name] = group

    for identity in identities:
        for member_of in identity.groups:
            if member_of not in groups:
                raise InputError(
                    f"identity {identity.name!r} references unknown group {member_of!r}"
                )

    scps_raw = raw.get("scps") or []
    if not isinstance(scps_raw, list):
        raise InputError("'scps' must be a list of policy documents")
    scps = tuple(
        parse_policy(item, f"scps[{index}]") for index, item in enumerate(scps_raw)
    )

    resource_raw = raw.get("resource_policies") or []
    if not isinstance(resource_raw, list):
        raise InputError("'resource_policies' must be a list")
    resource_policies: list[ResourcePolicy] = []
    for index, item in enumerate(resource_raw):
        if not isinstance(item, dict):
            raise InputError(f"resource_policies[{index}] must be an object")
        resource = item.get("resource")
        if not isinstance(resource, str) or not resource:
            raise InputError(f"resource_policies[{index}].resource is required")
        policy = parse_policy(item.get("policy"), f"resource_policies[{index}].policy")
        resource_policies.append(ResourcePolicy(resource=resource, policy=policy))

    return ScanInput(
        source=source,
        identities=identities,
        groups=groups,
        scps=scps,
        resource_policies=tuple(resource_policies),
    )
