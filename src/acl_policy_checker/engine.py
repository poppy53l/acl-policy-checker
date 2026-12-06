"""Exhaustive flow enumeration and policy comparison."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .evaluator import Router
from .model import SERVICES, AclConfig, Flow, Policy, Topology


class Outcome(str, Enum):
    """How one flow compares with the intended policy."""

    OK = "OK"
    VIOLATION = "VIOLATION"
    OUTAGE = "OUTAGE"


@dataclass(frozen=True)
class Finding:
    """The result of checking one flow against the policy."""

    flow: Flow
    intended: bool
    actual: bool
    outcome: Outcome
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.flow.src_name,
            "dst": self.flow.dst_name,
            "service": self.flow.service.name,
            "protocol": self.flow.service.protocol,
            "port": self.flow.service.port,
            "intended": "permit" if self.intended else "deny",
            "actual": "permit" if self.actual else "deny",
            "outcome": self.outcome.value,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Summary:
    """Counts for one configuration."""

    checks: int
    violations: int
    outages: int

    @property
    def mismatches(self) -> int:
        return self.violations + self.outages

    def to_dict(self) -> dict[str, int]:
        return {
            "checks": self.checks,
            "violations": self.violations,
            "outages": self.outages,
            "mismatches": self.mismatches,
        }


def all_flows(topology: Topology) -> list[Flow]:
    """Every ordered host pair and service, in deterministic order."""
    flows: list[Flow] = []
    for src_name in sorted(topology.hosts):
        for dst_name in sorted(topology.hosts):
            if src_name == dst_name:
                continue
            for service in SERVICES.values():
                flows.append(
                    Flow(
                        src_name=src_name,
                        dst_name=dst_name,
                        src_ip=topology.hosts[src_name],
                        dst_ip=topology.hosts[dst_name],
                        service=service,
                    )
                )
    return flows


def compare(topology: Topology, policy: Policy, config: AclConfig) -> list[Finding]:
    """Evaluate every flow and classify it against the intended policy."""
    router = Router(topology, config)
    findings: list[Finding] = []

    for flow in all_flows(topology):
        intended = policy.allows(flow.src_name, flow.dst_name, flow.service.name)
        actual, reason = router.check(flow)
        if actual == intended:
            outcome = Outcome.OK
        elif actual:
            outcome = Outcome.VIOLATION
        else:
            outcome = Outcome.OUTAGE
        findings.append(
            Finding(
                flow=flow,
                intended=intended,
                actual=actual,
                outcome=outcome,
                reason=reason,
            )
        )
    return findings


def summarise(findings: list[Finding]) -> Summary:
    """Count violations and outages in a result set."""
    return Summary(
        checks=len(findings),
        violations=sum(1 for finding in findings if finding.outcome is Outcome.VIOLATION),
        outages=sum(1 for finding in findings if finding.outcome is Outcome.OUTAGE),
    )
