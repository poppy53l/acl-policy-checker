from __future__ import annotations

import json
from pathlib import Path

import pytest

from acl_policy_checker.errors import ConfigError
from acl_policy_checker.loader import (
    load_config,
    load_json,
    load_policy,
    load_topology,
)

TOPOLOGY = {
    "description": "Two subnets for tests.",
    "interfaces": {
        "Gi0/0": "10.0.0.1/24",
        "Gi0/1": "10.0.1.1/24",
    },
    "hosts": {
        "a": "10.0.0.10",
        "b": "10.0.1.10",
    },
}

POLICY = {
    "description": "staff may use HTTP to the web server.",
    "rules": [{"src": "staff-pc", "dst": "web-server", "services": ["http"], "action": "permit"}],
}

CONFIG = {
    "description": "Permit everything.",
    "acls": {"ALLOW_ALL": [{"action": "permit", "protocol": "ip", "src": "any", "dst": "any"}]},
    "bindings": [{"interface": "Gi0/0", "direction": "in", "acl": "ALLOW_ALL"}],
}


def write_json(tmp_path: Path, name: str, data) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class TestTopology:
    def test_valid_topology(self, tmp_path):
        topology = load_topology(write_json(tmp_path, "topology.json", TOPOLOGY))
        assert topology.description.startswith("Two subnets")
        assert list(topology.hosts) == ["a", "b"]
        assert topology.interface_for(topology.hosts["a"]) == "Gi0/0"

    def test_description_is_optional(self, tmp_path):
        data = {key: value for key, value in TOPOLOGY.items() if key != "description"}
        topology = load_topology(write_json(tmp_path, "topology.json", data))
        assert topology.description == ""

    def test_unknown_key_is_rejected(self, tmp_path):
        data = dict(TOPOLOGY, subnet="typo")
        with pytest.raises(ConfigError, match="unknown key"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_invalid_json_has_location(self, tmp_path):
        path = tmp_path / "broken.json"
        path.write_text('{"interfaces": ', encoding="utf-8")
        with pytest.raises(ConfigError, match=r"invalid JSON at line 1"):
            load_json(path)

    def test_missing_file(self, tmp_path):
        with pytest.raises(ConfigError, match="file not found"):
            load_json(tmp_path / "missing.json")

    def test_top_level_must_be_object(self, tmp_path):
        path = tmp_path / "array.json"
        path.write_text("[]", encoding="utf-8")
        with pytest.raises(ConfigError, match="must be an object"):
            load_json(path)

    def test_overlapping_interfaces_are_rejected(self, tmp_path):
        data = dict(TOPOLOGY)
        data["interfaces"] = {"Gi0/0": "10.0.0.1/16", "Gi0/1": "10.0.1.1/24"}
        with pytest.raises(ConfigError, match="overlapping subnets"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_host_must_be_on_a_subnet(self, tmp_path):
        data = dict(TOPOLOGY)
        data["hosts"] = dict(TOPOLOGY["hosts"], a="172.16.0.10")
        with pytest.raises(ConfigError, match="not on any connected subnet"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_host_cannot_collide_with_router_address(self, tmp_path):
        data = dict(TOPOLOGY)
        data["hosts"] = dict(TOPOLOGY["hosts"], a="10.0.0.1")
        with pytest.raises(ConfigError, match="collides with a router interface"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_duplicate_host_addresses_are_rejected(self, tmp_path):
        data = dict(TOPOLOGY)
        data["hosts"] = {"a": "10.0.0.10", "b": "10.0.0.10"}
        with pytest.raises(ConfigError, match="already used by host"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_ipv6_is_rejected(self, tmp_path):
        data = dict(TOPOLOGY)
        data["interfaces"] = {"Gi0/0": "2001:db8::1/64"}
        with pytest.raises(ConfigError, match="only IPv4"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_empty_hosts_are_rejected(self, tmp_path):
        data = dict(TOPOLOGY, hosts={})
        with pytest.raises(ConfigError, match="hosts must not be empty"):
            load_topology(write_json(tmp_path, "topology.json", data))

    def test_missing_interfaces_are_rejected(self, tmp_path):
        data = {"hosts": {"a": "10.0.0.10"}}
        with pytest.raises(ConfigError, match="missing required key 'interfaces'"):
            load_topology(write_json(tmp_path, "topology.json", data))


class TestPolicy:
    def test_valid_policy(self, tmp_path, topology):
        policy = load_policy(write_json(tmp_path, "policy.json", POLICY), topology)
        assert len(policy.rules) == 1
        assert policy.allows("staff-pc", "web-server", "http")
        assert not policy.allows("web-server", "staff-pc", "http")

    def test_unknown_host_is_rejected(self, tmp_path, topology):
        data = {
            "rules": [
                {
                    "src": "ghost",
                    "dst": "web-server",
                    "services": ["http"],
                    "action": "permit",
                }
            ]
        }
        with pytest.raises(ConfigError, match="not defined in the topology"):
            load_policy(write_json(tmp_path, "policy.json", data), topology)

    def test_unknown_service_is_rejected(self, tmp_path, topology):
        data = {
            "rules": [
                {
                    "src": "staff-pc",
                    "dst": "web-server",
                    "services": ["telnet"],
                    "action": "permit",
                }
            ]
        }
        with pytest.raises(ConfigError, match="unknown service"):
            load_policy(write_json(tmp_path, "policy.json", data), topology)

    def test_any_service_is_accepted(self, tmp_path, topology):
        data = {
            "rules": [
                {
                    "src": "staff-pc",
                    "dst": "any",
                    "services": ["any"],
                    "action": "permit",
                }
            ]
        }
        policy = load_policy(write_json(tmp_path, "policy.json", data), topology)
        assert policy.allows("staff-pc", "db-server", "mysql")

    def test_empty_rules_are_rejected(self, tmp_path, topology):
        with pytest.raises(ConfigError, match="rules must not be empty"):
            load_policy(write_json(tmp_path, "policy.json", {"rules": []}), topology)

    def test_empty_services_are_rejected(self, tmp_path, topology):
        data = {
            "rules": [{"src": "staff-pc", "dst": "web-server", "services": [], "action": "permit"}]
        }
        with pytest.raises(ConfigError, match="services must not be empty"):
            load_policy(write_json(tmp_path, "policy.json", data), topology)

    def test_rule_unknown_key_is_rejected(self, tmp_path, topology):
        data = {
            "rules": [
                {
                    "src": "staff-pc",
                    "dst": "web-server",
                    "services": ["http"],
                    "action": "permit",
                    "port": 80,
                }
            ]
        }
        with pytest.raises(ConfigError, match="unknown key"):
            load_policy(write_json(tmp_path, "policy.json", data), topology)


class TestConfig:
    def test_valid_config(self, tmp_path, topology):
        config = load_config(write_json(tmp_path, "config.json", CONFIG), topology)
        assert config.description == "Permit everything."
        assert set(config.acls) == {"ALLOW_ALL"}
        assert config.bindings[("Gi0/0", "in")] == "ALLOW_ALL"

    def test_unknown_top_level_key_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG, acl=CONFIG["acls"])
        with pytest.raises(ConfigError, match="unknown key"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_invalid_action_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {"A": [{"action": "allow", "protocol": "ip", "src": "any", "dst": "any"}]}
        with pytest.raises(ConfigError, match="action must be 'permit' or 'deny'"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_invalid_protocol_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {"A": [{"action": "permit", "protocol": "gre", "src": "any", "dst": "any"}]}
        with pytest.raises(ConfigError, match="protocol must be one of"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_port_requires_tcp_or_udp(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "icmp",
                    "src": "any",
                    "dst": "any",
                    "dst_port": 80,
                }
            ]
        }
        with pytest.raises(ConfigError, match="only makes sense for tcp or udp"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    @pytest.mark.parametrize("port", [-1, 65536, "80", True])
    def test_invalid_port_is_rejected(self, tmp_path, topology, port):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "tcp",
                    "src": "any",
                    "dst": "any",
                    "dst_port": port,
                }
            ]
        }
        with pytest.raises(ConfigError, match="dst_port must be"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_invalid_network_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [{"action": "permit", "protocol": "ip", "src": "10.0.0.0/33", "dst": "any"}]
        }
        with pytest.raises(ConfigError, match="invalid IPv4 network"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_binding_must_reference_defined_acl(self, tmp_path, topology):
        data = dict(CONFIG)
        data["bindings"] = [{"interface": "Gi0/0", "direction": "in", "acl": "MISSING"}]
        with pytest.raises(ConfigError, match="is not defined under acls"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_binding_must_use_known_interface(self, tmp_path, topology):
        data = dict(CONFIG)
        data["bindings"] = [{"interface": "Gi9/9", "direction": "in", "acl": "ALLOW_ALL"}]
        with pytest.raises(ConfigError, match="unknown interface"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_binding_direction_is_validated(self, tmp_path, topology):
        data = dict(CONFIG)
        data["bindings"] = [{"interface": "Gi0/0", "direction": "sideways", "acl": "ALLOW_ALL"}]
        with pytest.raises(ConfigError, match="direction must be 'in' or 'out'"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_duplicate_binding_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG)
        data["bindings"] = [
            {"interface": "Gi0/0", "direction": "in", "acl": "ALLOW_ALL"},
            {"interface": "Gi0/0", "direction": "in", "acl": "ALLOW_ALL"},
        ]
        with pytest.raises(ConfigError, match="already has a"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_acl_rule_unknown_key_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "ip",
                    "src": "any",
                    "dst": "any",
                    "log": True,
                }
            ]
        }
        with pytest.raises(ConfigError, match="unknown key"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_established_is_parsed(self, tmp_path, topology):
        data = dict(CONFIG)
        data["bindings"] = []
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "tcp",
                    "src": "any",
                    "dst": "any",
                    "established": True,
                }
            ]
        }
        config = load_config(write_json(tmp_path, "config.json", data), topology)
        assert config.acls["A"][0].established is True

    def test_established_requires_tcp(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "icmp",
                    "src": "any",
                    "dst": "any",
                    "established": True,
                }
            ]
        }
        with pytest.raises(ConfigError, match="established only applies to tcp"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_established_cannot_be_combined_with_dst_port(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "tcp",
                    "src": "any",
                    "dst": "any",
                    "dst_port": 443,
                    "established": True,
                }
            ]
        }
        with pytest.raises(ConfigError, match="cannot be combined with dst_port"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    @pytest.mark.parametrize("value", ["yes", 1, 0, None])
    def test_established_must_be_boolean(self, tmp_path, topology, value):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "tcp",
                    "src": "any",
                    "dst": "any",
                    "established": value,
                }
            ]
        }
        with pytest.raises(ConfigError, match="established must be true or false"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    @pytest.mark.parametrize("icmp_type", ["echo", "echo-reply"])
    def test_icmp_type_is_parsed(self, tmp_path, topology, icmp_type):
        data = dict(CONFIG)
        data["bindings"] = []
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "icmp",
                    "src": "any",
                    "dst": "any",
                    "icmp_type": icmp_type,
                }
            ]
        }
        config = load_config(write_json(tmp_path, "config.json", data), topology)
        assert config.acls["A"][0].icmp_type == icmp_type

    def test_icmp_type_requires_icmp(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "tcp",
                    "src": "any",
                    "dst": "any",
                    "icmp_type": "echo-reply",
                }
            ]
        }
        with pytest.raises(ConfigError, match="icmp_type only applies to icmp"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_unknown_icmp_type_is_rejected(self, tmp_path, topology):
        data = dict(CONFIG)
        data["acls"] = {
            "A": [
                {
                    "action": "permit",
                    "protocol": "icmp",
                    "src": "any",
                    "dst": "any",
                    "icmp_type": "unreachable",
                }
            ]
        }
        with pytest.raises(ConfigError, match="icmp_type must be"):
            load_config(write_json(tmp_path, "config.json", data), topology)

    def test_config_without_bindings_is_valid(self, tmp_path, topology):
        data = {"acls": {}, "bindings": []}
        config = load_config(write_json(tmp_path, "config.json", data), topology)
        assert config.bindings == {}
