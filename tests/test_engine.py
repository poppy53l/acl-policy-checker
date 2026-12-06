from __future__ import annotations

from acl_policy_checker.engine import Outcome, all_flows, compare, summarise


def test_all_flows_is_exhaustive_and_deterministic(topology):
    flows = all_flows(topology)
    assert len(flows) == 100
    assert flows[0].src_name == "db-server"
    assert flows[0].dst_name == "guest-laptop"
    assert flows[0].service.name == "http"
    assert all(flow.src_name != flow.dst_name for flow in flows)
    assert flows == all_flows(topology)


def test_correct_config_has_no_mismatches(topology, policy, scenario):
    findings = compare(topology, policy, scenario("correct"))
    assert len(findings) == 100
    assert all(finding.outcome is Outcome.OK for finding in findings)
    summary = summarise(findings)
    assert summary.checks == 100
    assert summary.violations == 0
    assert summary.outages == 0
    assert summary.mismatches == 0


def test_violation_and_outage_are_classified(topology, policy, scenario):
    violations = summarise(compare(topology, policy, scenario("bug_broad_permit")))
    outages = summarise(compare(topology, policy, scenario("bug_missing_permit")))
    assert (violations.violations, violations.outages) == (3, 0)
    assert (outages.violations, outages.outages) == (0, 1)


def test_finding_serialises_for_machine_consumers(topology, policy, scenario):
    findings = compare(topology, policy, scenario("bug_missing_permit"))
    finding = next(item for item in findings if item.outcome is Outcome.OUTAGE)
    payload = finding.to_dict()
    assert payload == {
        "src": "staff-pc",
        "dst": "db-server",
        "service": "mysql",
        "protocol": "tcp",
        "port": 3306,
        "intended": "permit",
        "actual": "deny",
        "outcome": "OUTAGE",
        "reason": "blocked by STAFF_IN (Gi0/0 in): implicit deny at end of ACL",
    }


def test_summary_serialises(topology, policy, scenario):
    summary = summarise(compare(topology, policy, scenario("correct")))
    assert summary.to_dict() == {
        "checks": 100,
        "violations": 0,
        "outages": 0,
        "mismatches": 0,
    }
