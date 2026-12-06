"""Core data model: services, flows, topology, policies, and ACL rules."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Literal

Action = Literal["permit", "deny"]

VALID_ACTIONS = frozenset({"permit", "deny"})
VALID_PROTOCOLS = frozenset({"ip", "tcp", "udp", "icmp"})
PORT_PROTOCOLS = frozenset({"tcp", "udp"})

IPv4Address = ipaddress.IPv4Address
IPv4Interface = ipaddress.IPv4Interface
IPv4Network = ipaddress.IPv4Network


@dataclass(frozen=True)
class Service:
    """A transport service the checker evaluates."""

    name: str
    protocol: str
    port: int | None


#: Services are evaluated in this order, which keeps output deterministic.
SERVICES: dict[str, Service] = {
    "http": Service("http", "tcp", 80),
    "https": Service("https", "tcp", 443),
    "ssh": Service("ssh", "tcp", 22),
    "mysql": Service("mysql", "tcp", 3306),
    "icmp": Service("icmp", "icmp", None),
}


@dataclass(frozen=True)
class Flow:
    """One connection attempt: who talks to whom, using which service."""

    src_name: str
    dst_name: str
    src_ip: IPv4Address
    dst_ip: IPv4Address
    service: Service

    @property
    def label(self) -> str:
        """Human-readable flow label used in reports."""
        return f"{self.src_name} -> {self.dst_name} [{self.service.name}]"


@dataclass(frozen=True)
class Interface:
    """A router interface with an IPv4 address and its connected network."""

    name: str
    address: IPv4Interface

    @property
    def network(self) -> IPv4Network:
        return self.address.network


@dataclass(frozen=True)
class Topology:
    """The routed network under test."""

    description: str
    interfaces: dict[str, Interface]
    hosts: dict[str, IPv4Address]

    def interface_for(self, address: IPv4Address) -> str:
        """Return the interface whose connected network contains ``address``."""
        for interface in self.interfaces.values():
            if address in interface.network:
                return interface.name
        raise KeyError(f"{address} is not on a connected subnet")


@dataclass(frozen=True)
class AclRule:
    """One compiled ACL line.

    Addresses are parsed once at load time. ``protocol == "ip"`` matches every
    transport protocol, mirroring an extended ACL ``permit ip`` entry.
    """

    action: Action
    protocol: str
    src_text: str
    dst_text: str
    src_network: IPv4Network
    dst_network: IPv4Network
    dst_port: int | None = None

    def matches(self, flow: Flow) -> bool:
        if self.protocol != "ip" and self.protocol != flow.service.protocol:
            return False
        if flow.src_ip not in self.src_network:
            return False
        if flow.dst_ip not in self.dst_network:
            return False
        return self.dst_port is None or self.dst_port == flow.service.port

    def describe(self) -> str:
        port = f" eq {self.dst_port}" if self.dst_port is not None else ""
        return f"{self.action} {self.protocol} {self.src_text} {self.dst_text}{port}"


@dataclass(frozen=True)
class Binding:
    """An ACL applied to one interface and direction."""

    interface: str
    direction: str
    acl: str


@dataclass(frozen=True)
class AclConfig:
    """A full router ACL configuration."""

    description: str
    acls: dict[str, tuple[AclRule, ...]]
    bindings: dict[tuple[str, str], str]


@dataclass(frozen=True)
class PolicyRule:
    """One intended-policy rule, expressed with host names and service names."""

    src: str
    dst: str
    services: frozenset[str]
    action: Action

    def matches(self, src_name: str, dst_name: str, service_name: str) -> bool:
        if self.src not in ("any", src_name):
            return False
        if self.dst not in ("any", dst_name):
            return False
        return "any" in self.services or service_name in self.services


@dataclass(frozen=True)
class Policy:
    """The intended policy. First matching rule wins; the default is deny."""

    description: str
    rules: tuple[PolicyRule, ...]

    def allows(self, src_name: str, dst_name: str, service_name: str) -> bool:
        for rule in self.rules:
            if rule.matches(src_name, dst_name, service_name):
                return rule.action == "permit"
        return False
