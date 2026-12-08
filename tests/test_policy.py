"""Policy parsing tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_iamreach.errors import InputError, PolicyError
from baysoz_iamreach.policy import parse_policy, parse_scan_input


def test_parse_single_statement_object() -> None:
    policy = parse_policy({
        "Version": "2012-10-17",
        "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
    })
    assert policy.version == "2012-10-17"
    assert len(policy.statements) == 1
    assert policy.statements[0].actions == ("s3:GetObject",)


def test_effect_must_be_allowed_or_denied() -> None:
    with pytest.raises(PolicyError):
        parse_policy({"Statement": {"Effect": "allow", "Action": "*", "Resource": "*"}})


def test_action_and_notaction_conflict() -> None:
    with pytest.raises(PolicyError):
        parse_policy({
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:*",
                "NotAction": "iam:*",
                "Resource": "*",
            }
        })


def test_empty_statement_rejected() -> None:
    with pytest.raises(PolicyError):
        parse_policy({"Statement": []})


def test_scan_input_groups_and_references() -> None:
    scan = parse_scan_input({
        "identities": [{
            "type": "user",
            "name": "alice",
            "account": "123456789012",
            "groups": ["admins"],
            "policies": {"Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}},
        }],
        "groups": [{
            "name": "admins",
            "account": "123456789012",
            "policies": [{"Statement": {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}}],
        }],
    }, "<test>")
    assert scan.identities[0].arn == "arn:aws:iam::123456789012:user/alice"
    assert "admins" in scan.groups


def test_unknown_group_reference_rejected() -> None:
    with pytest.raises(InputError):
        parse_scan_input({
            "identities": [{
                "type": "user",
                "name": "alice",
                "account": "123456789012",
                "groups": ["ghosts"],
            }],
        })


def test_invalid_account_rejected() -> None:
    with pytest.raises(InputError):
        parse_scan_input({"identities": [{"type": "user", "name": "x", "account": "123"}]})


def test_invalid_identity_type_rejected() -> None:
    with pytest.raises(InputError):
        parse_scan_input({
            "identities": [{"type": "group", "name": "x", "account": "123456789012"}],
        })


def test_duplicate_group_rejected() -> None:
    with pytest.raises(InputError):
        parse_scan_input({
            "identities": [],
            "groups": [{"name": "g", "account": "123456789012"},
                       {"name": "g", "account": "123456789012"}],
        })


def test_resource_policy_parsed() -> None:
    scan = parse_scan_input({
        "identities": [],
        "resource_policies": [{
            "resource": "arn:aws:s3:::b/*",
            "policy": {"Statement": {
                "Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*",
            }},
        }],
    })
    assert scan.resource_policies[0].resource == "arn:aws:s3:::b/*"
