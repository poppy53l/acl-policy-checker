"""ACL evaluation: what the router actually does with a packet."""

from __future__ import annotations

from .model import AclConfig, AclRule, Flow, Topology


def evaluate_acl(rules: tuple[AclRule, ...], flow: Flow) -> tuple[bool, str]:
    """Walk an ACL top to bottom. First match wins; otherwise implicit deny."""
    for line_number, rule in enumerate(rules, start=1):
        if rule.matches(flow):
            permitted = rule.action == "permit"
            return permitted, f"line {line_number} ({rule.describe()})"
    return False, "implicit deny at end of ACL"


class Router:
    """A single router with connected subnets and ACLs bound to interfaces."""

    def __init__(self, topology: Topology, config: AclConfig) -> None:
        self.topology = topology
        self.config = config

    def check(self, flow: Flow) -> tuple[bool, str]:
        """Return ``(allowed, explanation)`` for one flow crossing the router."""
        ingress = self.topology.interface_for(flow.src_ip)
        egress = self.topology.interface_for(flow.dst_ip)

        if ingress == egress:
            # Same subnet: switched at layer 2, the router never sees the packet.
            return True, "same subnet: not routed, router ACLs do not apply"

        # A packet meets the inbound ACL of its ingress interface first,
        # then the outbound ACL of its egress interface.
        notes: list[str] = []
        for interface, direction in ((ingress, "in"), (egress, "out")):
            acl_name = self.config.bindings.get((interface, direction))
            if acl_name is None:
                continue
            permitted, detail = evaluate_acl(self.config.acls[acl_name], flow)
            if not permitted:
                return False, f"blocked by {acl_name} ({interface} {direction}): {detail}"
            notes.append(f"{acl_name} ({interface} {direction}) permitted at {detail}")

        if notes:
            return True, "; ".join(notes)

        # No ACL was evaluated on either hop. Distinguish an interface that has
        # no ACL at all from one where the ACL is bound the wrong way round:
        # the second is a real configuration bug with a different fix.
        misdirected = self.config.bindings.get((ingress, "out"))
        if misdirected is not None:
            return True, (
                f"{misdirected} is bound outbound on {ingress}, so it filters "
                f"traffic leaving for that subnet, not traffic entering from it"
            )
        return True, f"no ACL applied on the path ({ingress} -> {egress})"
