"""CLI tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_iamreach.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str) -> str:
    return str(FIXTURES / name)


def test_version_attributes_baysoz(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "Baysöz Labs" in capsys.readouterr().out


def test_help_attributes_baysoz(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "IAMREACH-PRIV-014" in out
    assert "Baysöz Labs" in out


def test_scan_json_gate_fails_on_critical(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", _fixture("escalation_chain.json"), "--format", "json",
                 "--fail-on", "critical"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["critical"] >= 1


def test_scan_fail_on_none_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", _fixture("admin_wildcard.json"), "--fail-on", "none"]) == 0
    assert "IAMREACH-ADMIN-001" in capsys.readouterr().out


def test_validate_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", _fixture("trust_and_resource.json")]) == 0
    assert "OK:" in capsys.readouterr().out


def test_explain_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", _fixture("escalation_chain.json"),
                 "--identity", "deploy-bot"]) == 0
    out = capsys.readouterr().out
    assert "deploy-bot" in out
    assert "ALLOW iam:PassRole" in out


def test_explain_single_action(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", _fixture("escalation_chain.json"),
                 "--identity", "deploy-bot", "--action", "iam:PassRole"]) == 0
    assert "ALLOW" in capsys.readouterr().out


def test_scan_output_file(tmp_path: Path) -> None:
    destination = tmp_path / "report.sarif"
    code = main(["scan", _fixture("escalation_chain.json"), "--format", "sarif",
                 "--fail-on", "none", "--output", str(destination)])
    assert code == 0
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"


def test_missing_file_returns_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "/nonexistent/does-not-exist.json"]) == 2
    assert "error:" in capsys.readouterr().err


def test_invalid_json_returns_two(tmp_path: Path,
                                  capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert main(["validate", str(broken)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_unknown_identity_returns_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", _fixture("escalation_chain.json"),
                 "--identity", "ghost"]) == 2
    assert "not found" in capsys.readouterr().err
