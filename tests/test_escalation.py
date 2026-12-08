"""Privilege-escalation engine tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_iamreach.escalation import CATALOG, ADMIN_RULE
from baysoz_iamreach.policy import parse_scan_input
from baysoz_iamreach.scanner import run_scan

FIXTURES = Path(__file__).parent / "fixtures"


def _scan_fixture(name: str):
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return parse_scan_input(document, name)


def _ids(result) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def test_catalog_ids_are_unique() -> None:
    ids = [rule.id for rule in (ADMIN_RULE, *CATALOG)]
    assert len(ids) == len(set(ids))


def test_passrole_lambda_chain_detected() -> None:
    result = run_scan(_scan_fixture("escalation_chain.json"))
    finding = next(f for f in result.findings if f.rule_id == "IAMREACH-PRIV-014")
    assert finding.severity == "critical"
    assert finding.identity == "deploy-bot"
    assert any("iam:PassRole <-" in item for item in finding.evidence)
    assert finding.witness


def test_wildcard_admin_detected() -> None:
    result = run_scan(_scan_fixture("admin_wildcard.json"))
    assert "IAMREACH-ADMIN-001" in _ids(result)


def test_explicit_deny_removes_finding() -> None:
    document = {
        "identities": [{
            "type": "user",
            "name": "alice",
            "account": "123456789012",
            "policies": [
                {"Statement": {"Effect": "Allow", "Action": "iam:CreatePolicyVersion",
                               "Resource": "*"}},
                {"Statement": {"Effect": "Deny", "Action": "iam:CreatePolicyVersion",
                               "Resource": "*"}},
            ],
        }],
    }
    result = run_scan(parse_scan_input(document))
    assert "IAMREACH-PRIV-001" not in _ids(result)


def test_conditional_grant_is_downgraded_then_confirmed() -> None:
    document = {
        "identities": [{
            "type": "user",
            "name": "alice",
            "account": "123456789012",
            "policies": [{"Statement": {
                "Effect": "Allow",
                "Action": "iam:CreatePolicyVersion",
                "Resource": "*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }}],
        }],
    }
    scan = parse_scan_input(document)
    unresolved = next(
        f for f in run_scan(scan).findings if f.rule_id == "IAMREACH-PRIV-001"
    )
    assert unresolved.conditional
    assert unresolved.severity == "medium"

    resolved = next(
        f for f in run_scan(scan, {"aws:MultiFactorAuthPresent": "true"}).findings
        if f.rule_id == "IAMREACH-PRIV-001"
    )
    assert not resolved.conditional
    assert resolved.severity == "high"


def test_partial_chain_does_not_trigger() -> None:
    document = {
        "identities": [{
            "type": "user",
            "name": "alice",
            "account": "123456789012",
            "policies": [{"Statement": {
                "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
            }}],
        }],
    }
    result = run_scan(parse_scan_input(document))
    assert "IAMREACH-PRIV-014" not in _ids(result)
