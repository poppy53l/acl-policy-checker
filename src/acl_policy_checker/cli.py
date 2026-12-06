"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import compare, summarise
from .errors import ConfigError
from .loader import load_config, load_policy, load_topology
from .reporting import render_json, render_text
from .suite import render_suite_json, render_suite_text, run_suite

COMMANDS = frozenset({"check", "validate", "suite"})


def _normalise_argv(argv: list[str]) -> list[str]:
    """Keep the original `acl_checker.py CONFIG` invocation working.

    The first release used a single positional configuration and an ``--all``
    flag. Those forms map to ``check`` and ``suite`` respectively.
    """
    if "--all" in argv:
        return ["suite"]
    if not argv or argv[0] in COMMANDS:
        return argv
    if any(not item.startswith("-") for item in argv):
        return ["check", *argv]
    return argv


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="acl-policy-checker",
        description=(
            "Compare router ACL decisions with an intended security policy. "
            "Exits 1 when a configuration has violations or outages."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="check one ACL configuration")
    check.add_argument("config", type=Path, help="ACL configuration JSON file")
    check.add_argument("--topology", type=Path, default=Path("network/topology.json"))
    check.add_argument("--policy", type=Path, default=Path("network/policy.json"))
    check.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    check.add_argument(
        "--show-all", action="store_true", help="also list flows that match the policy"
    )
    check.add_argument(
        "--exit-zero",
        action="store_true",
        help="return 0 even when mismatches are found (useful for reporting)",
    )
    check.set_defaults(func=_check)

    validate = subparsers.add_parser(
        "validate", help="validate a topology, policy, and configuration"
    )
    validate.add_argument("config", type=Path, help="ACL configuration JSON file")
    validate.add_argument("--topology", type=Path, default=Path("network/topology.json"))
    validate.add_argument("--policy", type=Path, default=Path("network/policy.json"))
    validate.set_defaults(func=_validate)

    suite = subparsers.add_parser(
        "suite", help="run every scenario and verify expected mismatch counts"
    )
    suite.add_argument("--suite", type=Path, default=Path("suite.json"))
    suite.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    suite.set_defaults(func=_suite)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_normalise_argv(list(sys.argv[1:] if argv is None else argv)))
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _check(args: argparse.Namespace) -> int:
    topology = load_topology(args.topology)
    policy = load_policy(args.policy, topology)
    config = load_config(args.config, topology)
    findings = compare(topology, policy, config)
    name = args.config.stem

    if args.format == "json":
        payload = render_json(name, config.description, findings, show_all=args.show_all)
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(name, config.description, findings, show_all=args.show_all))

    summary = summarise(findings)
    if args.exit_zero:
        return 0
    return 1 if summary.mismatches else 0


def _validate(args: argparse.Namespace) -> int:
    topology = load_topology(args.topology)
    policy = load_policy(args.policy, topology)
    config = load_config(args.config, topology)
    print(
        f"valid: {args.config} "
        f"({len(config.acls)} ACLs, {len(config.bindings)} bindings, "
        f"{len(policy.rules)} policy rules, {len(topology.hosts)} hosts)"
    )
    return 0


def _suite(args: argparse.Namespace) -> int:
    result = run_suite(args.suite)
    if args.format == "json":
        print(json.dumps(render_suite_json(result), indent=2))
    else:
        print(render_suite_text(result))
    return 0 if result.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
