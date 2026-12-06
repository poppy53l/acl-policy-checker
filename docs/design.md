# Design and evaluation model

This note explains what the checker computes, why it computes it that way, and
which questions it deliberately does not answer.

## Scope

The unit of analysis is a **flow**: a source host, a destination host, and one
service. The checker asks a single question for each flow:

> Given the ACLs bound to the router interfaces, would this packet be permitted?

It then compares that answer with the intended policy. It does not send packets,
query devices, or inspect live state. The input is a model; the output is a
statement about that model.

## Why enumerate flows

An ACL is an ordered predicate over packets. Reviewing it line by line is hard
because the effective policy is the composition of:

- rule order,
- the interface path,
- inbound and outbound filters,
- the implicit deny,
- and the difference between "defined" and "applied".

Enumeration turns that composition into concrete, checkable statements. With
five hosts and five services, the complete set is small enough to evaluate
exhaustively:

```text
5 hosts × 4 other hosts × 5 services = 100 flows per configuration
```

Exhaustive enumeration over a small model is simpler to trust than a symbolic
engine and produces findings that name the exact flow and ACL line.

## Algorithm

```text
for each source host:
    for each destination host (different from source):
        for each service:
            intended = policy.allows(source, destination, service)
            actual, reason = router.check(source, destination, service)
            classify(intended, actual)
```

`router.check`:

```text
ingress = interface containing source address
egress  = interface containing destination address

if ingress == egress:
    return permit, "same subnet: not routed"

for (interface, direction) in [(ingress, "in"), (egress, "out")]:
    acl = binding(interface, direction)
    if acl is absent:
        continue
    permitted, line = evaluate_acl(acl, flow)
    if not permitted:
        return deny, "blocked by acl at line ..."

return permit, "permitted by ..." or "no ACL on path"
```

`evaluate_acl`:

```text
for each rule in order:
    if rule matches the flow:
        return rule.action == "permit", "line N (...)"
return deny, "implicit deny at end of ACL"
```

A rule matches when all of the following hold:

- Its protocol is `ip`, or it equals the flow's transport protocol.
- The source address is inside the rule's source network.
- The destination address is inside the rule's destination network.
- If a destination port is present, it equals the flow's port.

Addresses are compiled to `ipaddress.IPv4Network` once at load time, so matching
does not re-parse strings per flow.

## Classification

| Policy intent | Network result | Outcome |
|---|---|---|
| permit | permit | `OK` |
| deny | deny | `OK` |
| deny | permit | `VIOLATION` |
| permit | deny | `OUTAGE` |

The names are chosen from the defender's point of view. A violation is a hole; an
outage is a service the policy promised but the configuration does not deliver.

## Same-subnet traffic

If source and destination are on the same connected subnet, the router does not
route the packet. In this model the flow is reported as permitted with an
explicit "not routed" reason. No Layer 2 control (port security, private VLAN,
VACL) is modelled.

This matters for interpreting results: the checker evaluates routed paths, not
all possible paths between two hosts.

## Stateless ACLs and the return path

The model treats ACLs as stateless, like extended ACLs in Packet Tracer. It
checks the initiator's packets only. A real TCP session also needs the reply
direction to be permitted, and the reference configuration here would likely
break return traffic (for example, `INTERNET_IN` denies everything entering from
the internet).

That is a deliberate limitation, not an oversight. Modelling return traffic
requires deciding whether the device is stateful, which changes the meaning of
every rule. The current model answers "can the initiator's packet pass?", which
is the question most ACL review actually asks.

## Determinism

Inputs are validated and normalised; hosts and flows are sorted; services are
evaluated in a fixed order; reports do not contain timestamps. Two runs over the
same inputs produce identical output. That makes reports diffable and lets the
scenario suite assert exact counts.

## Trust model

The checker trusts:

- the topology (it describes the network being modelled),
- the intended policy (it describes what the operator wants),
- the JSON translation of the device configuration.

It does not trust the configuration to be valid: malformed addresses, unknown
keys, bad actions, duplicate bindings, and dangling ACL references are rejected.

The largest risk is a wrong policy. The tool cannot detect an intent that is
itself incomplete. A clean result means "the ACLs match the policy you wrote",
not "the network is secure".

## Design trade-offs

| Choice | Benefit | Cost |
|---|---|---|
| Exhaustive enumeration | Simple, explainable, exact for the model | Scales with hosts × services |
| Separate policy vocabulary | Catches translation mistakes | Two files to maintain |
| Strict schema | Typos fail loudly | Less forgiving of extra metadata |
| Standard library only | No supply chain, trivial install | No YAML, no rich terminal output |
| JSON model | Portable and diffable | Does not ingest device configs |
| Fixed five services | Deterministic, readable counts | Does not cover arbitrary ports |

The scale is intentional. A small model that is completely understood is more
useful for teaching and for testing the checker than a large model with hidden
assumptions.

## Possible extensions

- Add a return-path mode and compare stateful versus stateless interpretations.
- Parse `show running-config` into the JSON model.
- Analyse rules symbolically to detect shadowing without enumerating hosts.
- Support address and port ranges.
- Add IPv6 and NAT.
- Emit SARIF or a CI annotation format for code-review integration.
