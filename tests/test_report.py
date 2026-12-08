"""Reporter tests (text, JSON, SARIF) — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_iamreach.policy import parse_scan_input
from baysoz_iamreach.report import render_json, render_sarif, render_text
from baysoz_iamreach.scanner import run_scan

FIXTURES = Path(__file__).parent / "fixtures"


def _result(name: str):
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return run_scan(parse_scan_input(document, name))


def test_text_report_has_attribution_and_findings() -> None:
    text = render_text(_result("admin_wildcard.json"))
    assert "Baysöz Labs" in text
    assert "IAMREACH-ADMIN-001" in text
    assert "mitigation:" in text


def test_json_report_is_valid_and_attributed() -> None:
    payload = json.loads(render_json(_result("admin_wildcard.json")))
    assert payload["tool"]["vendor"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert payload["tool"]["name"] == "baysoz-iamreach"
    assert payload["summary"]["total"] >= 1
    assert payload["findings"][0]["rule_id"]


def test_sarif_report_structure() -> None:
    payload = json.loads(render_sarif(_result("escalation_chain.json")))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-iamreach"
    assert "Baysöz Labs" in run["tool"]["driver"]["organization"]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert run["results"]
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in ("error", "warning", "note")


def test_empty_report() -> None:
    result = run_scan(parse_scan_input({"identities": []}, "<empty>"))
    assert "No findings." in render_text(result)
    payload = json.loads(render_json(result))
    assert payload["summary"]["total"] == 0
    sarif = json.loads(render_sarif(result))
    assert sarif["runs"][0]["results"] == []
