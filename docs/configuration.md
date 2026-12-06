# Configuration reference

The tool reads four kinds of JSON file:

| File | Role |
|---|---|
| `network/topology.json` | The routed network being modelled |
| `network/policy.json` | What the administrator intends to allow |
| `configs/*.json` | What the router ACLs actually do |
| `suite.json` | A set of configurations and their expected results |

All files are UTF-8 JSON objects. Validation is strict: unknown keys are
rejected so that a typo cannot silently disable a check.

## Topology

```json
{
  "description": "One router, five subnets, one host per subnet.",
  "interfaces": {
    "Gi0/0": "192.168.10.1/24",
    "Gi0/1": "192.168.20.1/24",
    "Gi0/2": "192.168.30.1/24",
    "Gi0/3": "192.168.40.1/24",
    "Gi0/4": "203.0.113.1/24"
  },
  "hosts": {
    "staff-pc": "192.168.10.10",
    "guest-laptop": "192.168.20.10",
    "web-server": "192.168.30.10",
    "db-server": "192.168.40.10",
    "internet-host": "203.0.113.10"
  }
}
```

| Key | Required | Rules |
|---|---|---|
| `description` | no | String |
| `interfaces` | yes | Non-empty object of interface name → IPv4 interface in CIDR form |
| `hosts` | yes | Non-empty object of host name → IPv4 address |

Validation checks:

- Only IPv4 is accepted.
- Interface subnets must not overlap.
- Every host must fall inside exactly one connected subnet.
- A host address may not equal a router interface address.
- Two host names may not share an address.

The topology defines the names that the policy may use. Adding a host means
adding it here first.

## Intended policy

```json
{
  "description": "What the network is supposed to allow.",
  "rules": [
    {
      "src": "staff-pc",
      "dst": "web-server",
      "services": ["http", "https", "ssh", "icmp"],
      "action": "permit"
    },
    {
      "src": "guest-laptop",
      "dst": "internet-host",
      "services": ["http", "https"],
      "action": "permit"
    }
  ]
}
```

| Key | Required | Rules |
|---|---|---|
| `description` | no | String |
| `rules` | yes | Non-empty array, evaluated top to bottom |

Each rule:

| Key | Required | Rules |
|---|---|---|
| `src` | yes | A host name from the topology, or `"any"` |
| `dst` | yes | A host name from the topology, or `"any"` |
| `services` | yes | Non-empty array of `http`, `https`, `ssh`, `mysql`, `icmp`, or `["any"]` |
| `action` | yes | `"permit"` or `"deny"` |

Semantics:

- **First match wins.** Order matters.
- **The default is deny.** A flow not covered by any rule is forbidden.
- A rule with `"services": ["any"]` matches every service.
- `"any"` as a host matches every host, including the source or destination
  itself.

The policy deliberately does **not** use CIDRs. It is written in operational
terms (hosts and services), while the ACLs are written in device terms (addresses
and ports). The checker is the translation layer between the two.

## ACL configuration

```json
{
  "description": "Reference configuration that should match the policy exactly.",
  "acls": {
    "STAFF_IN": [
      {
        "action": "permit",
        "protocol": "tcp",
        "src": "192.168.10.0/24",
        "dst": "192.168.30.0/24",
        "dst_port": 80
      },
      {
        "action": "deny",
        "protocol": "ip",
        "src": "any",
        "dst": "any"
      }
    ]
  },
  "bindings": [
    {"interface": "Gi0/0", "direction": "in", "acl": "STAFF_IN"}
  ]
}
```

| Key | Required | Rules |
|---|---|---|
| `description` | no | String |
| `acls` | yes | Object of ACL name → array of rules (may be empty) |
| `bindings` | yes | Array of interface/direction/ACL bindings (may be empty) |

Each ACL rule:

| Key | Required | Rules |
|---|---|---|
| `action` | yes | `"permit"` or `"deny"` |
| `protocol` | yes | `"ip"`, `"tcp"`, `"udp"`, or `"icmp"` |
| `src` | yes | `"any"` or an IPv4 CIDR; host bits are ignored |
| `dst` | yes | `"any"` or an IPv4 CIDR; host bits are ignored |
| `dst_port` | no | Integer 0–65535; only valid with `tcp` or `udp` |
| `established` | no | Boolean; only valid with `tcp`, and not with `dst_port` |
| `icmp_type` | no | `"echo"` or `"echo-reply"`; only valid with `icmp` |

`established` and `icmp_type` are the two ways to open the reply direction
without opening a new connection in that direction. `dst_port` cannot be
combined with `established` because a reply is addressed to the client's
ephemeral port, not to the service port.

Reply traffic is a first-class packet. A permitted TCP or ICMP conversation is
only counted as working if the responder's packet also passes the ACLs on its
path, so a configuration can have zero violations and still contain outages
because replies are dropped. A plain rule with neither qualifier matches both
directions, which mirrors a real stateless ACL: `permit ip any any` permits
answers as well as requests. UDP replies are not modelled because an extended
ACL has no reply-only keyword for UDP; a UDP conversation is checked in the
request direction only.

Each binding:

| Key | Required | Rules |
|---|---|---|
| `interface` | yes | An interface name from the topology |
| `direction` | yes | `"in"` or `"out"` |
| `acl` | yes | An ACL name defined under `acls` |

Semantics:

- An ACL is an ordered list. First match wins; if nothing matches, the implicit
  deny applies.
- A packet meets the **inbound** ACL of its ingress interface, then the
  **outbound** ACL of its egress interface. A deny at either stage blocks it.
- Only one ACL may be bound per interface and direction. A duplicate binding is
  a validation error.
- A binding that references an undefined ACL is a validation error. (A device
  would not let you apply a non-existent ACL; silently treating it as permit
  would hide the mistake.)
- An ACL that is defined but never bound has no effect. That is not a validation
  error, because it is a legitimate scenario to test — and `bug_unapplied_acl`
  does exactly that.
- An unbound interface/direction has no filtering. Traffic passes.

## Scenario suite

```json
{
  "description": "Reference configuration plus six configurations with one planted mistake each.",
  "topology": "network/topology.json",
  "policy": "network/policy.json",
  "scenarios": [
    {"config": "configs/correct.json", "violations": 0, "outages": 0},
    {"config": "configs/bug_broad_permit.json", "violations": 3, "outages": 0}
  ]
}
```

| Key | Required | Rules |
|---|---|---|
| `description` | no | String |
| `topology` | yes | Path, relative to the suite file |
| `policy` | yes | Path, relative to the suite file |
| `scenarios` | yes | Non-empty array |
| `scenarios[].config` | yes | Path, relative to the suite file |
| `scenarios[].violations` | yes | Expected violation count (non-negative integer) |
| `scenarios[].outages` | yes | Expected outage count (non-negative integer) |

`acl-policy-checker suite` exits `1` if any actual count differs from the
expected count. This is the tool checking its own documented results.

### Adding a scenario

1. Add the configuration under `configs/`.
2. Run `acl-policy-checker check configs/your_file.json`.
3. Confirm the findings are what you intended, not an artefact.
4. Add the configuration and its counts to `suite.json`.
5. Run `acl-policy-checker suite`.

## Common mistakes the validator catches

| Mistake | Error |
|---|---|
| `"dst-port"` instead of `"dst_port"` | Unknown key |
| `"action": "allow"` | Action must be `permit` or `deny` |
| `"protocol": "gre"` | Protocol must be one of the supported values |
| `"dst_port": 80` with `"protocol": "icmp"` | Port only valid for TCP/UDP |
| `"established": true` with `"protocol": "icmp"` | Established only applies to TCP |
| `"established": true` with `"dst_port"` | Established cannot be combined with a port |
| `"icmp_type": "echo-reply"` with `"protocol": "tcp"` | ICMP type only applies to ICMP |
| `"icmp_type": "unreachable"` | ICMP type must be `echo` or `echo-reply` |
| `"src": "10.0.0.0/33"` | Invalid IPv4 network |
| A policy referring to a host not in the topology | Host is not defined |
| A binding to an unknown interface | Unknown interface |
| A binding to an undefined ACL | ACL is not defined under `acls` |
| Two ACLs bound to the same interface and direction | Duplicate binding |
| Two hosts with the same address | Address already used |
