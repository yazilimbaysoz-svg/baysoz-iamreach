"""Effective-permission evaluation tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_iamreach.evaluate import Evaluator
from baysoz_iamreach.policy import parse_scan_input


def _doc(**identity: object) -> dict:
    base = {"type": "user", "name": "alice", "account": "123456789012"}
    base.update(identity)
    return {"identities": [base]}


def _allow(action: str, resource: str = "*", **extra: object) -> dict:
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    statement.update(extra)
    return {"Statement": statement}


def _scan(doc: dict):
    return parse_scan_input(doc, "<test>")


def test_identity_allow_and_implicit_deny() -> None:
    evaluator = Evaluator(_scan(_doc(policies=[_allow("s3:GetObject")])))
    identity = evaluator.scan.identities[0]
    assert evaluator.evaluate_action(identity, "s3:GetObject", "*").allowed
    assert not evaluator.evaluate_action(identity, "s3:PutObject", "*").allowed


def test_explicit_deny_overrides_allow() -> None:
    deny = {"Statement": {"Effect": "Deny", "Action": "iam:CreatePolicyVersion",
                          "Resource": "*"}}
    evaluator = Evaluator(_scan(_doc(policies=[_allow("iam:*"), deny])))
    identity = evaluator.scan.identities[0]
    decision = evaluator.evaluate_action(identity, "iam:CreatePolicyVersion", "*")
    assert not decision.allowed
    assert decision.reason == "explicit-deny"


def test_group_policy_contributes_allows() -> None:
    doc = _doc(groups=["power"])
    doc["groups"] = [{"name": "power", "account": "123456789012",
                      "policies": [_allow("iam:AttachUserPolicy")]}]
    evaluator = Evaluator(_scan(doc))
    identity = evaluator.scan.identities[0]
    assert evaluator.allows_any(identity, "iam:AttachUserPolicy").allowed


def test_permission_boundary_restricts() -> None:
    boundary = _allow("s3:GetObject")
    evaluator = Evaluator(_scan(_doc(policies=[_allow("*")], boundary=boundary)))
    identity = evaluator.scan.identities[0]
    assert evaluator.evaluate_action(identity, "s3:GetObject", "*").allowed
    blocked = evaluator.evaluate_action(identity, "s3:PutObject", "*")
    assert not blocked.allowed
    assert blocked.reason == "boundary"
    assert not evaluator.evaluate_action(identity, "iam:CreateUser", "*").allowed


def test_scp_restricts() -> None:
    doc = _doc(policies=[_allow("*")])
    doc["scps"] = [{"Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}]
    evaluator = Evaluator(_scan(doc))
    identity = evaluator.scan.identities[0]
    assert evaluator.evaluate_action(identity, "s3:GetObject", "*").allowed
    assert not evaluator.evaluate_action(identity, "iam:CreateUser", "*").allowed
    assert evaluator.evaluate_action(identity, "iam:CreateUser", "*").reason == "scp"


def test_allows_any_with_scoped_resource() -> None:
    policy = _allow("lambda:CreateFunction", "arn:aws:lambda:us-east-1:123456789012:function:*")
    evaluator = Evaluator(_scan(_doc(policies=[policy])))
    identity = evaluator.scan.identities[0]
    assert evaluator.allows_any(identity, "lambda:CreateFunction").allowed


def test_not_action_semantics() -> None:
    policy = {"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}}
    evaluator = Evaluator(_scan(_doc(policies=[policy])))
    identity = evaluator.scan.identities[0]
    assert evaluator.allows_any(identity, "s3:GetObject").allowed
    assert not evaluator.allows_any(identity, "iam:CreateUser").allowed


def test_resource_policy_grants_specific_resource() -> None:
    doc = _doc()
    doc["resource_policies"] = [{
        "resource": "arn:aws:s3:::shared/*",
        "policy": {"Statement": {
            "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::shared/*",
        }},
    }]
    evaluator = Evaluator(_scan(doc))
    identity = evaluator.scan.identities[0]
    decision = evaluator.evaluate_action(identity, "s3:GetObject", "arn:aws:s3:::shared/x")
    assert decision.allowed
    assert any("resource:" in grant for grant in decision.grants)


def test_full_admin_detection_and_boundary_suppression() -> None:
    evaluator = Evaluator(_scan(_doc(policies=[_allow("*")])))
    identity = evaluator.scan.identities[0]
    assert evaluator.has_full_admin(identity) is not None

    bounded = Evaluator(_scan(_doc(policies=[_allow("*")], boundary=_allow("s3:GetObject"))))
    assert bounded.has_full_admin(bounded.scan.identities[0]) is None
