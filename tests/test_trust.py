"""Trust-policy analysis tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_iamreach.policy import parse_scan_input
from baysoz_iamreach.scanner import run_scan

FIXTURES = Path(__file__).parent / "fixtures"


def _scan_fixture(name: str):
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return parse_scan_input(document, name)


def test_oidc_wildcard_subject_flagged() -> None:
    result = run_scan(_scan_fixture("oidc_wildcard.json"))
    ids = {finding.rule_id for finding in result.findings}
    assert "IAMREACH-TRUST-002" in ids
    assert "IAMREACH-TRUST-003" in ids
    broad = next(f for f in result.findings if f.rule_id == "IAMREACH-TRUST-002")
    assert broad.severity in ("high", "critical")


def test_cross_account_and_wildcard_principal_and_bucket() -> None:
    result = run_scan(_scan_fixture("trust_and_resource.json"))
    ids = {finding.rule_id for finding in result.findings}
    assert "IAMREACH-TRUST-001" in ids
    assert "IAMREACH-TRUST-006" in ids
    assert "IAMREACH-RSPOL-001" in ids
    wildcard = next(f for f in result.findings if f.rule_id == "IAMREACH-TRUST-001")
    assert wildcard.severity == "critical"


def test_narrow_oidc_is_clean() -> None:
    document = {
        "identities": [{
            "type": "role",
            "name": "safe-role",
            "account": "222222222222",
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {
                        "Federated": (
                            "arn:aws:iam::222222222222:oidc-provider/"
                            "token.actions.githubusercontent.com"
                        )
                    },
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringEquals": {
                            "token.actions.githubusercontent.com:sub":
                                "repo:acme/app:ref:refs/heads/main",
                            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        }
                    },
                },
            },
        }],
    }
    result = run_scan(parse_scan_input(document))
    assert not any(
        finding.rule_id.startswith("IAMREACH-TRUST") for finding in result.findings
    )
