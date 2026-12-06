from __future__ import annotations

import ipaddress

import pytest

from acl_policy_checker.evaluator import Router, evaluate_acl
from acl_policy_checker.model import (
    SERVICES,
    AclConfig,
    AclRule,
    Flow,
    Interface,
    Topology,
)


def flow(src: str, dst: str, service: str = "http") -> Flow:
    return Flow(
        src_name="a",
        dst_name="b",
        src_ip=ipaddress.ip_address(src),
        dst_ip=ipaddress.ip_address(dst),
        service=SERVICES[service],
    )


def rule(
    *,
    action: str = "permit",
    protocol: str = "tcp",
    src: str = "any",
    dst: str = "any",
    port: int | None = None,
) -> AclRule:
    return AclRule(
        action=action,  # type: ignore[arg-type]
        protocol=protocol,
        src_text=src,
        dst_text=dst,
        src_network=ipaddress.ip_network("0.0.0.0/0" if src == "any" else src),
        dst_network=ipaddress.ip_network("0.0.0.0/0" if dst == "any" else dst),
        dst_port=port,
    )


class TestRuleMatching:
    def test_port_must_match(self):
        line = rule(port=80)
        assert line.matches(flow("10.0.0.1", "10.0.0.2", "http"))
        assert not line.matches(flow("10.0.0.1", "10.0.0.2", "https"))

    def test_protocol_ip_matches_everything(self):
        line = rule(action="deny", protocol="ip")
        assert line.matches(flow("10.0.0.1", "10.0.0.2", "icmp"))

    def test_protocol_is_enforced(self):
        line = rule(protocol="tcp", port=22)
        assert line.matches(flow("10.0.0.1", "10.0.0.2", "ssh"))
        assert not line.matches(flow("10.0.0.1", "10.0.0.2", "icmp"))

    def test_subnet_membership(self):
        line = rule(protocol="ip", src="10.0.0.0/24")
        assert line.matches(flow("10.0.0.5", "8.8.8.8"))
        assert not line.matches(flow("10.0.1.5", "8.8.8.8"))

    def test_describe_includes_port(self):
        assert rule(port=443).describe() == "permit tcp any any eq 443"
        assert rule(protocol="ip").describe() == "permit ip any any"


class TestAclEvaluation:
    def test_first_match_wins(self):
        rules = (
            rule(action="deny", port=22),
            rule(action="permit", protocol="ip"),
        )
        assert evaluate_acl(rules, flow("1.1.1.1", "2.2.2.2", "ssh"))[0] is False
        assert evaluate_acl(rules, flow("1.1.1.1", "2.2.2.2", "http"))[0] is True

    def test_implicit_deny(self):
        allowed, reason = evaluate_acl((rule(port=80),), flow("1.1.1.1", "2.2.2.2", "https"))
        assert allowed is False
        assert "implicit deny" in reason

    def test_explanation_names_the_matching_line(self):
        allowed, reason = evaluate_acl(
            (rule(action="deny", protocol="ip"),), flow("1.1.1.1", "2.2.2.2")
        )
        assert allowed is False
        assert "line 1" in reason
        assert "deny ip any any" in reason


def two_subnet_topology() -> Topology:
    return Topology(
        description="test",
        interfaces={
            "Gi0/0": Interface("Gi0/0", ipaddress.ip_interface("10.0.0.1/24")),
            "Gi0/1": Interface("Gi0/1", ipaddress.ip_interface("10.0.1.1/24")),
        },
        hosts={
            "a": ipaddress.ip_address("10.0.0.10"),
            "b": ipaddress.ip_address("10.0.1.10"),
        },
    )


class TestRouter:
    def test_same_subnet_is_not_routed(self):
        topology = Topology(
            description="same subnet",
            interfaces={"Gi0/0": Interface("Gi0/0", ipaddress.ip_interface("192.168.1.1/24"))},
            hosts={
                "a": ipaddress.ip_address("192.168.1.10"),
                "b": ipaddress.ip_address("192.168.1.20"),
            },
        )
        config = AclConfig(description="", acls={}, bindings={})
        allowed, reason = Router(topology, config).check(flow("192.168.1.10", "192.168.1.20"))
        assert allowed is True
        assert "same subnet" in reason

    def test_no_acl_means_permit(self):
        config = AclConfig(description="", acls={}, bindings={})
        allowed, reason = Router(two_subnet_topology(), config).check(
            flow("10.0.0.10", "10.0.1.10")
        )
        assert allowed is True
        assert "no ACL applied" in reason

    def test_inbound_acl_blocks(self):
        config = AclConfig(
            description="",
            acls={"DENY_ALL": (rule(action="deny", protocol="ip"),)},
            bindings={("Gi0/0", "in"): "DENY_ALL"},
        )
        allowed, reason = Router(two_subnet_topology(), config).check(
            flow("10.0.0.10", "10.0.1.10")
        )
        assert allowed is False
        assert "Gi0/0 in" in reason

    def test_outbound_acl_blocks_after_inbound_permits(self):
        config = AclConfig(
            description="",
            acls={
                "ALLOW_HTTP": (rule(port=80),),
                "DENY_ALL": (rule(action="deny", protocol="ip"),),
            },
            bindings={
                ("Gi0/0", "in"): "ALLOW_HTTP",
                ("Gi0/1", "out"): "DENY_ALL",
            },
        )
        allowed, reason = Router(two_subnet_topology(), config).check(
            flow("10.0.0.10", "10.0.1.10")
        )
        assert allowed is False
        assert "Gi0/1 out" in reason

    def test_both_acls_may_permit(self):
        config = AclConfig(
            description="",
            acls={
                "ALLOW_HTTP": (rule(port=80),),
                "ALLOW_ALL": (rule(protocol="ip"),),
            },
            bindings={
                ("Gi0/0", "in"): "ALLOW_HTTP",
                ("Gi0/1", "out"): "ALLOW_ALL",
            },
        )
        allowed, reason = Router(two_subnet_topology(), config).check(
            flow("10.0.0.10", "10.0.1.10")
        )
        assert allowed is True
        assert "Gi0/0 in" in reason
        assert "Gi0/1 out" in reason

    def test_unknown_interface_raises(self):
        topology = two_subnet_topology()
        with pytest.raises(KeyError):
            topology.interface_for(ipaddress.ip_address("172.16.0.1"))
