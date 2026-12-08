"""Matching-engine tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_iamreach.matching import (
    action_matches,
    arn_matches,
    check_conditions,
    glob_match,
)


def test_glob_star_and_question() -> None:
    assert glob_match("iam:Create*", "iam:CreateUser")
    assert glob_match("iam:Get?ser", "iam:GetUser")
    assert not glob_match("iam:Get?ser", "iam:GetUserPolicy")


def test_action_matching_is_case_insensitive() -> None:
    assert action_matches("IAM:createpolicyversion", "iam:CreatePolicyVersion")
    assert action_matches("s3:*", "s3:GetObject")


def test_arn_matching_is_case_sensitive() -> None:
    assert arn_matches("arn:aws:s3:::Bucket/*", "arn:aws:s3:::Bucket/key")
    assert not arn_matches("arn:aws:s3:::bucket/*", "arn:aws:s3:::Bucket/key")


def test_string_equals_and_like() -> None:
    assert check_conditions({"StringEquals": {"aws:PrincipalTag/team": "red"}},
                            {"aws:PrincipalTag/team": "red"}).satisfied
    assert not check_conditions({"StringEquals": {"aws:PrincipalTag/team": "red"}},
                                {"aws:PrincipalTag/team": "blue"}).satisfied
    assert check_conditions({"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/*"}},
                           {"aws:PrincipalArn": "arn:aws:iam::1:role/x"}).satisfied


def test_negated_missing_key_is_true() -> None:
    result = check_conditions({"StringNotEquals": {"aws:SourceVpc": "vpc-1"}}, {})
    assert result.satisfied
    assert result.decidable


def test_null_operator() -> None:
    assert check_conditions({"Null": {"aws:TokenIssueTime": "true"}}, {}).satisfied
    assert not check_conditions({"Null": {"aws:TokenIssueTime": "true"}},
                                {"aws:TokenIssueTime": "x"}).satisfied


def test_if_exists_suffix() -> None:
    result = check_conditions({"StringEqualsIfExists": {"aws:x": "1"}}, {})
    assert result.satisfied


def test_ip_and_numeric_and_date() -> None:
    assert check_conditions({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
                           {"aws:SourceIp": "10.1.2.3"}).satisfied
    assert not check_conditions({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
                                {"aws:SourceIp": "192.168.0.1"}).satisfied
    assert check_conditions({"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}},
                           {"aws:MultiFactorAuthAge": "100"}).satisfied
    assert check_conditions({"DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"}},
                           {"aws:CurrentTime": "2026-01-01T00:00:00Z"}).satisfied


def test_bool_operator() -> None:
    assert check_conditions({"Bool": {"aws:SecureTransport": "true"}},
                           {"aws:SecureTransport": "true"}).satisfied
    assert not check_conditions({"Bool": {"aws:SecureTransport": "true"}},
                                {"aws:SecureTransport": "false"}).satisfied


def test_set_qualifiers() -> None:
    assert check_conditions(
        {"ForAnyValue:StringEquals": {"aws:TagKeys": ["team"]}},
        {"aws:TagKeys": ["owner", "team"]},
    ).satisfied
    assert not check_conditions(
        {"ForAllValues:StringEquals": {"aws:TagKeys": ["team"]}},
        {"aws:TagKeys": ["owner", "team"]},
    ).satisfied


def test_context_none_is_conditional() -> None:
    result = check_conditions({"StringEquals": {"aws:PrincipalArn": "arn:aws:iam::1:role/x"}},
                              None)
    assert result.satisfied
    assert not result.decidable


def test_unknown_operator_is_undecidable() -> None:
    result = check_conditions({"BinaryEquals": {"aws:x": "y"}}, {"aws:x": "y"})
    assert result.satisfied
    assert not result.decidable
