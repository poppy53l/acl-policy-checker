from __future__ import annotations

import pytest

from acl_policy_checker.engine import Outcome, compare, summarise

EXPECTED = {
    "correct": (0, 0),
    "bug_return_blocked": (0, 11),
    "bug_broad_permit": (3, 0),
    "bug_rule_order": (4, 0),
    "bug_missing_permit": (0, 1),
    "bug_unapplied_acl": (18, 0),
    "bug_wrong_direction": (18, 2),
}


def findings_for(topology, policy, scenario, name):
    return compare(topology, policy, scenario(name))


def mismatches(findings, outcome):
    return {
        (finding.flow.src_name, finding.flow.dst_name, finding.flow.service.name)
        for finding in findings
        if finding.outcome is outcome
    }


@pytest.mark.parametrize(("name", "expected"), sorted(EXPECTED.items()))
def test_scenario_matches_expected_counts(topology, policy, scenario, name, expected):
    summary = summarise(findings_for(topology, policy, scenario, name))
    assert (summary.violations, summary.outages) == expected


def test_broad_permit_allows_exactly_three_unintended_http_flows(topology, policy, scenario):
    violations = mismatches(
        findings_for(topology, policy, scenario, "bug_broad_permit"), Outcome.VIOLATION
    )
    assert violations == {
        ("guest-laptop", "staff-pc", "http"),
        ("guest-laptop", "web-server", "http"),
        ("guest-laptop", "db-server", "http"),
    }


def test_rule_order_shadows_the_ssh_deny(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "bug_rule_order")
    violations = mismatches(findings, Outcome.VIOLATION)
    assert ("web-server", "db-server", "ssh") in violations
    assert ("web-server", "db-server", "mysql") not in violations
    assert not mismatches(findings, Outcome.OUTAGE)


def test_missing_permit_is_a_single_outage(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "bug_missing_permit")
    assert mismatches(findings, Outcome.OUTAGE) == {("staff-pc", "db-server", "mysql")}
    assert not mismatches(findings, Outcome.VIOLATION)


def test_unapplied_acl_opens_the_guest_network(topology, policy, scenario):
    violations = mismatches(
        findings_for(topology, policy, scenario, "bug_unapplied_acl"), Outcome.VIOLATION
    )
    assert ("guest-laptop", "db-server", "mysql") in violations
    assert len(violations) == 18


def test_wrong_direction_matches_unapplied_acl(topology, policy, scenario):
    wrong_direction = findings_for(topology, policy, scenario, "bug_wrong_direction")
    unapplied = findings_for(topology, policy, scenario, "bug_unapplied_acl")
    assert mismatches(wrong_direction, Outcome.VIOLATION) == mismatches(
        unapplied, Outcome.VIOLATION
    )


def test_wrong_direction_names_the_misdirected_binding(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "bug_wrong_direction")
    violations = [f for f in findings if f.outcome is Outcome.VIOLATION]
    assert violations
    assert all("GUEST_IN is bound outbound on Gi0/1" in finding.reason for finding in violations)


def test_unapplied_acl_reports_a_missing_binding(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "bug_unapplied_acl")
    violations = [f for f in findings if f.outcome is Outcome.VIOLATION]
    assert violations
    assert all("no ACL applied" in finding.reason for finding in violations)


def test_missing_reply_permit_breaks_every_allowed_service(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "bug_return_blocked")
    outages = [f for f in findings if f.outcome is Outcome.OUTAGE]
    assert len(outages) == 11
    assert all(finding.reason.startswith("reply blocked: ") for finding in outages)
    assert {finding.flow.src_name for finding in outages} == {
        "guest-laptop",
        "staff-pc",
        "web-server",
    }


def test_wrong_direction_also_breaks_the_guest_replies(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "bug_wrong_direction")
    outages = [f for f in findings if f.outcome is Outcome.OUTAGE]
    assert {(f.flow.src_name, f.flow.dst_name, f.flow.service.name) for f in outages} == {
        ("guest-laptop", "internet-host", "http"),
        ("guest-laptop", "internet-host", "https"),
    }
    assert all("GUEST_IN" in finding.reason for finding in outages)


def test_correct_config_is_clean(topology, policy, scenario):
    findings = findings_for(topology, policy, scenario, "correct")
    assert all(finding.outcome is Outcome.OK for finding in findings)
