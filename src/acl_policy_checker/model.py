"""Core data model: services, flows, topology, policies, and ACL rules."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, replace
from typing import Literal

Action = Literal["permit", "deny"]

VALID_ACTIONS = frozenset({"permit", "deny"})
VALID_PROTOCOLS = frozenset({"ip", "tcp", "udp", "icmp"})
PORT_PROTOCOLS = frozenset({"tcp", "udp"})
ICMP_TYPES = frozenset({"echo", "echo-reply"})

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
    """One connection attempt: who talks to whom, using which service.

    ``is_return`` marks the packet the responder sends back. Addresses are
    already swapped in that case, so the same path and ACL evaluation apply.
    """

    src_name: str
    dst_name: str
    src_ip: IPv4Address
    dst_ip: IPv4Address
    service: Service
    is_return: bool = False

    @property
    def label(self) -> str:
        """Human-readable flow label used in reports."""
        return f"{self.src_name} -> {self.dst_name} [{self.service.name}]"

    def reply(self) -> Flow:
        """Return the packet the responder sends back for this flow."""
        return replace(
            self,
            src_name=self.dst_name,
            dst_name=self.src_name,
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            is_return=True,
        )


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

    ``established`` mirrors the Cisco TCP keyword: it matches only reply packets,
    so it opens the return half of a session without opening a new session in
    that direction. ``icmp_type`` does the same job for ICMP (``echo`` versus
    ``echo-reply``), which has no ``established`` equivalent.
    """

    action: Action
    protocol: str
    src_text: str
    dst_text: str
    src_network: IPv4Network
    dst_network: IPv4Network
    dst_port: int | None = None
    established: bool = False
    icmp_type: str | None = None

    def matches(self, flow: Flow) -> bool:
        if self.protocol != "ip" and self.protocol != flow.service.protocol:
            return False
        if flow.src_ip not in self.src_network:
            return False
        if flow.dst_ip not in self.dst_network:
            return False
        if self.dst_port is not None and (flow.is_return or self.dst_port != flow.service.port):
            # A reply leaves the server from its service port and is addressed
            # to the client's ephemeral port, so a destination-port rule only
            # matches the initiating packet.
            return False
        if self.established and (flow.service.protocol != "tcp" or not flow.is_return):
            return False
        if self.icmp_type is not None:
            if flow.service.protocol != "icmp":
                return False
            reply_type = self.icmp_type == "echo-reply"
            if reply_type != flow.is_return:
                return False
        return True

    def describe(self) -> str:
        port = f" eq {self.dst_port}" if self.dst_port is not None else ""
        qualifier = ""
        if self.established:
            qualifier = " established"
        elif self.icmp_type is not None:
            qualifier = f" {self.icmp_type}"
        return f"{self.action} {self.protocol} {self.src_text} {self.dst_text}{port}{qualifier}"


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
