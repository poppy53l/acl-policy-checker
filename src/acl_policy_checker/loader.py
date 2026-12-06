"""Load and validate topology, policy, and ACL configuration files.

Validation happens once, at the boundary. Everything after this module can
assume that networks are parseable, host names are known, and every ACL
reference resolves.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

from .errors import ConfigError
from .model import (
    ICMP_TYPES,
    PORT_PROTOCOLS,
    SERVICES,
    VALID_ACTIONS,
    VALID_PROTOCOLS,
    AclConfig,
    AclRule,
    Interface,
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    Policy,
    PolicyRule,
    Topology,
)

TOPOLOGY_KEYS = frozenset({"description", "interfaces", "hosts"})
POLICY_KEYS = frozenset({"description", "rules"})
POLICY_RULE_KEYS = frozenset({"src", "dst", "services", "action"})
CONFIG_KEYS = frozenset({"description", "acls", "bindings"})
ACL_RULE_KEYS = frozenset(
    {"action", "protocol", "src", "dst", "dst_port", "established", "icmp_type"}
)
BINDING_KEYS = frozenset({"interface", "direction", "acl"})


def load_json(path: Path | str) -> dict[str, Any]:
    """Read a JSON object from disk, raising :class:`ConfigError` on failure."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: file not found") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read file: {exc}") from exc

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"{path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top-level JSON value must be an object")
    return data


def load_topology(path: Path | str) -> Topology:
    """Load and validate a network topology."""
    path = Path(path)
    data = load_json(path)
    _reject_unknown_keys(data, TOPOLOGY_KEYS, str(path))
    description = _optional_string(data, "description", str(path))

    raw_interfaces = _require_mapping(data, "interfaces", str(path))
    if not raw_interfaces:
        raise ConfigError(f"{path}: interfaces must not be empty")

    interfaces: dict[str, Interface] = {}
    for name, value in raw_interfaces.items():
        where = f"{path}: interfaces.{name}"
        text = _expect_string(value, where)
        try:
            address = ipaddress.ip_interface(text)
        except ValueError as exc:
            raise ConfigError(f"{where}: invalid IPv4 interface {text!r}: {exc}") from exc
        if address.version != 4:
            raise ConfigError(f"{where}: only IPv4 is supported, got {text!r}")
        if name in interfaces:
            raise ConfigError(f"{where}: duplicate interface name")
        interfaces[name] = Interface(name=name, address=IPv4Interface(address))

    names = list(interfaces)
    for index, first in enumerate(names):
        for second in names[index + 1 :]:
            if interfaces[first].network.overlaps(interfaces[second].network):
                raise ConfigError(
                    f"{path}: interfaces {first} and {second} have overlapping subnets "
                    f"({interfaces[first].network} and {interfaces[second].network})"
                )

    raw_hosts = _require_mapping(data, "hosts", str(path))
    if not raw_hosts:
        raise ConfigError(f"{path}: hosts must not be empty")

    hosts: dict[str, IPv4Address] = {}
    seen_addresses: dict[IPv4Address, str] = {}
    for name, value in raw_hosts.items():
        where = f"{path}: hosts.{name}"
        text = _expect_string(value, where)
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ConfigError(f"{where}: invalid IPv4 address {text!r}: {exc}") from exc
        if address.version != 4:
            raise ConfigError(f"{where}: only IPv4 is supported, got {text!r}")
        if address in seen_addresses:
            raise ConfigError(
                f"{where}: address {address} is already used by host {seen_addresses[address]!r}"
            )
        if any(address == iface.address.ip for iface in interfaces.values()):
            raise ConfigError(f"{where}: address {address} collides with a router interface")
        matching = [iface.name for iface in interfaces.values() if address in iface.network]
        if not matching:
            raise ConfigError(f"{where}: {address} is not on any connected subnet")
        if len(matching) > 1:
            raise ConfigError(f"{where}: {address} matches several subnets: {', '.join(matching)}")
        seen_addresses[IPv4Address(address)] = name
        hosts[name] = IPv4Address(address)

    return Topology(description=description, interfaces=interfaces, hosts=hosts)


def load_policy(path: Path | str, topology: Topology) -> Policy:
    """Load and validate an intended policy against a known topology."""
    path = Path(path)
    data = load_json(path)
    _reject_unknown_keys(data, POLICY_KEYS, str(path))
    description = _optional_string(data, "description", str(path))

    raw_rules = _require_list(data, "rules", str(path))
    if not raw_rules:
        raise ConfigError(f"{path}: rules must not be empty")

    rules: list[PolicyRule] = []
    for index, raw in enumerate(raw_rules):
        where = f"{path}: rules[{index}]"
        mapping = _expect_mapping(raw, where)
        _reject_unknown_keys(mapping, POLICY_RULE_KEYS, where)

        src = _require_string(mapping, "src", where)
        dst = _require_string(mapping, "dst", where)
        for label, host in (("src", src), ("dst", dst)):
            if host != "any" and host not in topology.hosts:
                raise ConfigError(f"{where}: {label} host {host!r} is not defined in the topology")

        raw_services = _require_list(mapping, "services", where)
        if not raw_services:
            raise ConfigError(f"{where}: services must not be empty; use ['any'] for all")
        services: set[str] = set()
        for service in raw_services:
            service_name = _expect_string(service, f"{where}.services")
            if service_name != "any" and service_name not in SERVICES:
                known = ", ".join(SERVICES)
                raise ConfigError(
                    f"{where}: unknown service {service_name!r}; expected any or one of {known}"
                )
            services.add(service_name)

        action = _require_action(mapping, where)
        rules.append(
            PolicyRule(
                src=src,
                dst=dst,
                services=frozenset(services),
                action=action,
            )
        )

    return Policy(description=description, rules=tuple(rules))


def load_config(path: Path | str, topology: Topology) -> AclConfig:
    """Load and validate one router ACL configuration."""
    path = Path(path)
    data = load_json(path)
    _reject_unknown_keys(data, CONFIG_KEYS, str(path))
    description = _optional_string(data, "description", str(path))

    raw_acls = _require_mapping(data, "acls", str(path))
    acls: dict[str, tuple[AclRule, ...]] = {}
    for acl_name, raw_rules in raw_acls.items():
        where = f"{path}: acls.{acl_name}"
        if not isinstance(acl_name, str) or not acl_name:
            raise ConfigError(f"{path}: ACL names must be non-empty strings")
        rule_list = _expect_list(raw_rules, where)
        compiled = tuple(
            _load_acl_rule(rule, f"{where}[{index}]") for index, rule in enumerate(rule_list)
        )
        acls[acl_name] = compiled

    raw_bindings = _require_list(data, "bindings", str(path))
    bindings: dict[tuple[str, str], str] = {}
    for index, raw in enumerate(raw_bindings):
        where = f"{path}: bindings[{index}]"
        mapping = _expect_mapping(raw, where)
        _reject_unknown_keys(mapping, BINDING_KEYS, where)

        interface = _require_string(mapping, "interface", where)
        direction = _require_string(mapping, "direction", where)
        acl = _require_string(mapping, "acl", where)

        if interface not in topology.interfaces:
            raise ConfigError(
                f"{where}: unknown interface {interface!r}; expected one of "
                f"{', '.join(sorted(topology.interfaces))}"
            )
        if direction not in ("in", "out"):
            raise ConfigError(f"{where}: direction must be 'in' or 'out', got {direction!r}")
        if acl not in acls:
            raise ConfigError(f"{where}: ACL {acl!r} is not defined under acls")
        key = (interface, direction)
        if key in bindings:
            raise ConfigError(
                f"{where}: interface {interface} already has a {direction}bound ACL "
                f"({bindings[key]})"
            )
        bindings[key] = acl

    return AclConfig(description=description, acls=acls, bindings=bindings)


def _load_acl_rule(raw: Any, where: str) -> AclRule:
    mapping = _expect_mapping(raw, where)
    _reject_unknown_keys(mapping, ACL_RULE_KEYS, where)

    action = _require_action(mapping, where)
    protocol = _require_string(mapping, "protocol", where)
    if protocol not in VALID_PROTOCOLS:
        raise ConfigError(
            f"{where}: protocol must be one of {', '.join(sorted(VALID_PROTOCOLS))}, "
            f"got {protocol!r}"
        )

    src_text = _require_string(mapping, "src", where)
    dst_text = _require_string(mapping, "dst", where)
    src_network = _parse_network(src_text, f"{where}.src")
    dst_network = _parse_network(dst_text, f"{where}.dst")

    raw_port = mapping.get("dst_port")
    dst_port: int | None = None
    if raw_port is not None:
        if protocol not in PORT_PROTOCOLS:
            raise ConfigError(
                f"{where}: dst_port only makes sense for tcp or udp, not {protocol!r}"
            )
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise ConfigError(f"{where}: dst_port must be an integer, got {raw_port!r}")
        if not 0 <= raw_port <= 65535:
            raise ConfigError(f"{where}: dst_port must be between 0 and 65535")
        dst_port = raw_port

    established, icmp_type = _load_reply_selector(mapping, where, protocol, dst_port)

    return AclRule(
        action=action,
        protocol=protocol,
        src_text=src_text,
        dst_text=dst_text,
        src_network=src_network,
        dst_network=dst_network,
        dst_port=dst_port,
        established=established,
        icmp_type=icmp_type,
    )


def _load_reply_selector(
    mapping: dict[str, Any],
    where: str,
    protocol: str,
    dst_port: int | None,
) -> tuple[bool, str | None]:
    """Parse the keywords that match reply traffic only."""
    raw_established = mapping.get("established", False)
    if not isinstance(raw_established, bool):
        raise ConfigError(f"{where}: established must be true or false, got {raw_established!r}")
    if raw_established and protocol != "tcp":
        raise ConfigError(f"{where}: established only applies to tcp, not {protocol!r}")
    if raw_established and dst_port is not None:
        raise ConfigError(
            f"{where}: established cannot be combined with dst_port; a reply is "
            f"addressed to the client's ephemeral port, not the service port"
        )

    raw_icmp_type = mapping.get("icmp_type")
    icmp_type: str | None = None
    if raw_icmp_type is not None:
        if protocol != "icmp":
            raise ConfigError(f"{where}: icmp_type only applies to icmp, not {protocol!r}")
        if not isinstance(raw_icmp_type, str) or raw_icmp_type not in ICMP_TYPES:
            raise ConfigError(
                f"{where}: icmp_type must be 'echo' or 'echo-reply', got {raw_icmp_type!r}"
            )
        icmp_type = raw_icmp_type

    return raw_established, icmp_type


def _parse_network(text: str, where: str) -> IPv4Network:
    if text == "any":
        return IPv4Network("0.0.0.0/0")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ConfigError(f"{where}: invalid IPv4 network {text!r}: {exc}") from exc
    if network.version != 4:
        raise ConfigError(f"{where}: only IPv4 is supported, got {text!r}")
    return IPv4Network(network)


def _require_action(mapping: dict[str, Any], where: str) -> str:
    action = _require_string(mapping, "action", where)
    if action not in VALID_ACTIONS:
        raise ConfigError(f"{where}: action must be 'permit' or 'deny', got {action!r}")
    return action


def _expect_mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected a JSON object")
    return value


def _expect_list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConfigError(f"{where}: expected a JSON array")
    return value


def _expect_string(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected a string, got {type(value).__name__}")
    return value


def _require_mapping(data: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    if key not in data:
        raise ConfigError(f"{where}: missing required key {key!r}")
    return _expect_mapping(data[key], f"{where}: {key}")


def _require_list(data: dict[str, Any], key: str, where: str) -> list[Any]:
    if key not in data:
        raise ConfigError(f"{where}: missing required key {key!r}")
    return _expect_list(data[key], f"{where}: {key}")


def _require_string(data: dict[str, Any], key: str, where: str) -> str:
    if key not in data:
        raise ConfigError(f"{where}: missing required key {key!r}")
    return _expect_string(data[key], f"{where}: {key}")


def _optional_string(data: dict[str, Any], key: str, where: str) -> str:
    if key not in data:
        return ""
    return _expect_string(data[key], f"{where}: {key}")


def _reject_unknown_keys(data: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(repr(key) for key in unknown)}; "
            f"allowed keys are {', '.join(sorted(allowed))}"
        )
