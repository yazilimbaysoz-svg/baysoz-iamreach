"""Command-line interface for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

Commands: ``scan``, ``validate``, ``explain`` and ``rules``.  ``scan`` emits
text, JSON or SARIF and can gate CI via ``--fail-on``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import VENDOR, VERSION_TEXT, __version__
from .errors import IamReachError, InputError
from .escalation import ADMIN_RULE, CATALOG, required_actions
from .evaluate import Evaluator
from .model import SEVERITIES
from .policy import parse_scan_input
from .report import render
from .scanner import run_scan, threshold_failed

_EPILOG = (
    f"Baysöz Labs <baysozlabs@proton.me> — https://github.com\n"
    f"Offline, deterministic AWS IAM privilege-escalation oracle (v{__version__})."
)


def _read_input(path: str) -> tuple[Any, str]:
    if path == "-":
        source = "<stdin>"
        text = sys.stdin.read()
    else:
        source = path
        file_path = Path(path)
        text = file_path.read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {source}: {exc}") from exc
    return document, source


def _context_from_pairs(pairs: list[str] | None) -> dict[str, Any] | None:
    if not pairs:
        return None
    context: dict[str, Any] = {}
    for pair in pairs:
        key, separator, value = pair.partition("=")
        if not separator or not key.strip():
            raise InputError(f"context entry {pair!r} must be KEY=VALUE")
        key = key.strip()
        value = value.strip()
        existing = context.get(key)
        if existing is None:
            context[key] = value
        elif isinstance(existing, list):
            existing.append(value)
        else:
            context[key] = [existing, value]
    return context


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _cmd_scan(args: argparse.Namespace) -> int:
    document, source = _read_input(args.input)
    scan = parse_scan_input(document, source)
    context = _context_from_pairs(args.context)
    result = run_scan(scan, context)
    _emit(render(result, args.format), args.output)
    if threshold_failed(result, args.fail_on):
        return 1
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    document, source = _read_input(args.input)
    scan = parse_scan_input(document, source)
    print(
        f"OK: {source}: {len(scan.identities)} identities, "
        f"{len(scan.groups)} groups, {len(scan.scps)} scps, "
        f"{len(scan.resource_policies)} resource policies"
    )
    return 0


def _cmd_rules(_: argparse.Namespace) -> int:
    print(f"baysoz-iamreach {__version__} escalation catalogue — {VENDOR}")
    print("")
    for rule in (ADMIN_RULE, *CATALOG):
        print(f"{rule.id}  [{rule.severity}]  {rule.title}")
        print(f"    requires: {', '.join(rule.requires)}")
        print(f"    {rule.description}")
        print("")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    document, source = _read_input(args.input)
    scan = parse_scan_input(document, source)
    identity = next((item for item in scan.identities if item.name == args.identity), None)
    if identity is None:
        raise InputError(f"identity {args.identity!r} not found in {source}")
    context = _context_from_pairs(args.context)
    evaluator = Evaluator(scan)

    print(f"baysoz-iamreach {__version__} explain — {VENDOR}")
    print(f"identity: {identity.name} ({identity.kind}) {identity.arn}")
    print("")

    if args.action:
        if args.resource:
            decision = evaluator.evaluate_action(
                identity, args.action, args.resource, context
            )
            verdict = "ALLOW" if decision.allowed else "DENY"
            print(f"action: {args.action}  resource: {args.resource}  ->  {verdict}")
            print(f"reason: {decision.reason}")
            for grant in decision.grants:
                print(f"  grant: {grant}")
            if decision.deny:
                print(f"  deny: {decision.deny}")
            if decision.conditional:
                print("  note: condition could not be fully resolved (conditional)")
            return 0
        grant = evaluator.allows_any(identity, args.action, context)
        verdict = "ALLOW" if grant.allowed else "DENY"
        print(f"action: {args.action}  resource: any  ->  {verdict}")
        print(f"reason: {grant.reason}")
        for label in grant.grants:
            print(f"  grant: {label}")
        if grant.conditional:
            print("  note: condition could not be fully resolved (conditional)")
        return 0

    admin = evaluator.has_full_admin(identity, context)
    if admin is not None:
        print(f"FULL ADMIN: yes (conditional={admin.conditional}) via {', '.join(admin.grants)}")
    else:
        print("FULL ADMIN: no")
    print("")
    for action in required_actions():
        grant = evaluator.allows_any(identity, action, context)
        status = "ALLOW" if grant.allowed else "deny "
        conditional = " (conditional)" if grant.conditional else ""
        print(f"  {status} {action}{conditional}  [{grant.reason}]")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iamreach",
        description=(
            "Offline AWS IAM effective-permissions and privilege-escalation oracle "
            "with deterministic text, JSON and SARIF 2.1.0 CI gates."
        ),
        epilog=_EPILOG,
    )
    parser.add_argument("--version", action="version", version=VERSION_TEXT)
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="scan a document and report findings")
    scan.add_argument("input", help="JSON scan document, or '-' for stdin")
    scan.add_argument(
        "-f", "--format", choices=("text", "json", "sarif"), default="text",
        help="output format (default: text)",
    )
    scan.add_argument("-o", "--output", help="write the report to a file")
    scan.add_argument(
        "--fail-on", choices=("none", *SEVERITIES), default="high",
        help="exit 1 when a finding meets this severity (default: high)",
    )
    scan.add_argument(
        "--context", action="append", metavar="KEY=VALUE",
        help="request-context key for condition evaluation; repeatable",
    )
    scan.set_defaults(handler=_cmd_scan)

    validate = subparsers.add_parser("validate", help="validate a scan document")
    validate.add_argument("input", help="JSON scan document, or '-' for stdin")
    validate.set_defaults(handler=_cmd_validate)

    explain = subparsers.add_parser("explain", help="explain effective permissions")
    explain.add_argument("input", help="JSON scan document, or '-' for stdin")
    explain.add_argument("--identity", required=True, help="identity name to explain")
    explain.add_argument("--action", help="evaluate a single action")
    explain.add_argument("--resource", help="resource ARN for --action (default: *)")
    explain.add_argument("--context", action="append", metavar="KEY=VALUE")
    explain.set_defaults(handler=_cmd_explain)

    rules = subparsers.add_parser("rules", help="list the escalation rule catalogue")
    rules.set_defaults(handler=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return int(handler(args))
    except IamReachError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
