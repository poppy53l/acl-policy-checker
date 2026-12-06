# ACL Policy Checker

[![CI](https://github.com/poppy53l/acl-policy-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/poppy53l/acl-policy-checker/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A router ACL can be syntactically valid and still fail to implement the security
policy it was meant to enforce. This tool models a small routed network, evaluates
**every host pair and service** against the ACLs the way the router would, and
compares the result with an intended policy written separately.

It reports two kinds of mismatch:

- **`VIOLATION`** — the network permits traffic the policy forbids (a security hole).
- **`OUTAGE`** — the network blocks traffic the policy requires (a broken service).

A successful ping proves one ICMP exchange. It does not prove that the guest
network cannot reach the database, that a `deny` line is reachable, or that an
ACL is actually applied to the right interface. This tool checks all of that over
a fixed model, deterministically.

## Why this exists

ACL review by eye fails in predictable ways:

- A broad `permit ... any` appears above a narrower `deny`, so the deny never matches.
- An ACL is defined but never bound to an interface.
- An ACL is bound in the wrong direction.
- A destination is broader than intended (`any` instead of one subnet).
- A required `permit` is simply missing.

Each of those is a one-line mistake that a syntax check will not catch. The six
configurations in [`configs/`](configs/) reproduce each failure mode and one
correct reference.

## Quick start

Python 3.10 or later. The runtime has no third-party dependencies.

```bash
git clone https://github.com/poppy53l/acl-policy-checker.git
cd acl-policy-checker

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
# source .venv/bin/activate

pip install -e ".[dev]"

# One configuration
acl-policy-checker check configs/correct.json
acl-policy-checker check configs/bug_broad_permit.json

# The full scenario suite
acl-policy-checker suite
```

The original invocation still works from a clone without installing:

```bash
python acl_checker.py configs/correct.json
python acl_checker.py --all
```

## Example output

`acl-policy-checker check configs/bug_broad_permit.json`:

```text
=== bug_broad_permit ===
Planted bug: guest HTTP rule uses dst 'any' instead of the internet subnet.
100 checks | 3 violations | 0 outages

  VIOLATION guest-laptop -> db-server [http]: policy says deny, network allowed
            reason: GUEST_IN (Gi0/1 in) permitted at line 1 (permit tcp 192.168.20.0/24 any eq 80)
  VIOLATION guest-laptop -> staff-pc [http]: policy says deny, network allowed
            reason: GUEST_IN (Gi0/1 in) permitted at line 1 (permit tcp 192.168.20.0/24 any eq 80)
  VIOLATION guest-laptop -> web-server [http]: policy says deny, network allowed
            reason: GUEST_IN (Gi0/1 in) permitted at line 1 (permit tcp 192.168.20.0/24 any eq 80)

Result: FAIL (3 mismatches)
```

Every finding names the flow and the exact ACL line that decided it, so the
report can be acted on without re-deriving the evaluation by hand.

## How it works

```text
network/topology.json ─┐
network/policy.json ───┼─> validate ─> enumerate flows ─> evaluate ACLs ─> compare
configs/*.json ────────┘                                                    │
                                                              text / JSON report
```

1. **Load and validate.** Unknown keys, malformed CIDRs, unknown hosts, duplicate
   bindings, and references to undefined ACLs are rejected with a precise error.
2. **Enumerate.** Five hosts produce 20 ordered pairs; five services per pair
   produce **100 checks** per configuration.
3. **Evaluate the path.** Ingress interface inbound ACL first, then egress
   interface outbound ACL. Within each ACL, first match wins; the implicit deny
   at the end applies if nothing matches. Same-subnet traffic is noted as
   unrouted and bypasses router ACLs.
4. **Compare with intent.** Each result is `OK`, `VIOLATION`, or `OUTAGE`.
5. **Report.** Stable text output for humans, JSON for CI and dashboards.

The model network has one router, five subnets (staff, guest, web server,
database, internet), and one host per subnet. The intended policy is expressed
with host and service names; the ACLs are expressed with CIDRs and ports. Keeping
the two representations independent is deliberate: the checker translates between
them instead of trusting one to describe the other.

See [`docs/design.md`](docs/design.md) for the evaluation algorithm and
[`docs/configuration.md`](docs/configuration.md) for the file schemas.

## The scenario suite

[`suite.json`](suite.json) records the expected violation and outage count for
each configuration. `acl-policy-checker suite` re-runs all six and fails if the
tool disagrees with its own documented results. This turns the examples into
regression tests for the evaluator itself.

| Configuration | Planted mistake | Violations | Outages |
|---|---|---:|---:|
| `correct` | none | 0 | 0 |
| `bug_broad_permit` | guest HTTP rule uses destination `any` | 3 | 0 |
| `bug_rule_order` | `deny ssh` sits below a broad `permit ip` | 4 | 0 |
| `bug_missing_permit` | staff → database MySQL permit removed | 0 | 1 |
| `bug_unapplied_acl` | guest ACL defined but never bound | 18 | 0 |
| `bug_wrong_direction` | guest ACL bound outbound instead of inbound | 18 | 0 |

The broad-permit case exposes exactly three unintended HTTP flows: to the staff
PC, the web server, and the database. The missing-permit case is the opposite
failure: no security hole, but staff lose MySQL access. Both are reported with
the same mechanism.

`bug_unapplied_acl` and `bug_wrong_direction` both produce 18 violations,
because in both the guest ACL never filters guest traffic. They are not the same
finding: the unapplied case reports that nothing is bound on the path, while the
wrong-direction case names the interface and the direction the ACL is actually
bound in. The distinction changes the fix — bind the ACL, or flip its direction.

## CLI

| Command | Purpose |
|---|---|
| `acl-policy-checker check CONFIG` | Check one configuration |
| `acl-policy-checker validate CONFIG` | Validate files without evaluating |
| `acl-policy-checker suite` | Run the scenario suite and verify expected counts |

Useful options:

| Option | Purpose |
|---|---|
| `--topology PATH` | Topology file (default `network/topology.json`) |
| `--policy PATH` | Intended policy (default `network/policy.json`) |
| `--format text\|json` | Output format (default `text`) |
| `--show-all` | Include flows that match the policy |
| `--exit-zero` | Report mismatches without failing the process |
| `--suite PATH` | Suite file (default `suite.json`) |

Exit codes:

- `0` — every checked configuration matches the policy, or the suite passed.
- `1` — mismatches found, or a suite expectation failed.
- `2` — invalid input, unreadable file, or usage error.

JSON output is designed for automation:

```json
{
  "config": "bug_missing_permit",
  "result": "fail",
  "summary": {
    "checks": 100,
    "violations": 0,
    "outages": 1,
    "mismatches": 1
  },
  "findings": [
    {
      "src": "staff-pc",
      "dst": "db-server",
      "service": "mysql",
      "protocol": "tcp",
      "port": 3306,
      "intended": "permit",
      "actual": "deny",
      "outcome": "OUTAGE"
    }
  ]
}
```

## Design decisions

- **Standard library only.** The runtime is `argparse`, `ipaddress`, `json`, and
  `dataclasses`. Nothing to audit, nothing to pin.
- **Policy and configuration are separate artifacts.** A checker that compares
  an ACL with itself proves nothing. Intent is written in a different vocabulary
  and validated against the same topology.
- **Validate at the boundary.** The loader rejects unknown keys rather than
  silently ignoring a typo such as `dst-port`.
- **Evaluate, don't pattern-match.** Every address is compiled once and every
  flow is simulated through the actual interface path.
- **Determinism.** Hosts, flows, and output order are stable, so two runs are
  byte-comparable and diffs stay readable.
- **The suite is executable documentation.** Expected counts live next to the
  scenarios and are enforced in CI.

## Limitations

This is a teaching-scale model, not a verification tool for production networks.
It is explicit about where the model stops:

- **Request direction only.** It checks packets from the connection initiator.
  ACLs are stateless here, as with extended ACLs in Packet Tracer, so reply
  traffic would also need to be permitted. The reference configuration would
  likely break real return traffic (for example, `INTERNET_IN` denies
  everything). Proving that a session completes requires modelling the return
  path.
- **One router, one host per subnet.** Traffic inside a subnet is switched at
  Layer 2 and bypasses router ACLs. The model records this but does not test
  Layer 2 controls such as port security or VLAN ACLs.
- **Five services only.** The checker is exhaustive over HTTP, HTTPS, SSH, MySQL,
  and ICMP, not over all 65,535 ports. A rule that opens an unlisted port would
  not be noticed.
- **No NAT, fragments, IPv6, TCP flags, or logging.**
- **Hand-written JSON, not device configuration.** It does not parse Cisco
  `show running-config` output.
- **The intended policy is trusted.** If the policy is wrong or incomplete, the
  checker will faithfully confirm the wrong thing.
- **It checks the model, not the device.** Reachability, hardware state, and
  control-plane behaviour are out of scope.

## Development

```bash
pip install -e ".[dev]"

ruff format --check .
ruff check .
pytest --cov --cov-report=term-missing
acl-policy-checker suite
python -m build
```

The suite has **86 tests** and 94% branch coverage. CI runs lint, formatting,
tests, the scenario suite, and a wheel build on Python 3.10, 3.11, and 3.12.

```text
src/acl_policy_checker/
  model.py       services, flows, topology, policies, compiled ACL rules
  loader.py      JSON loading, strict validation, clear error messages
  evaluator.py   ACL matching and the ingress/egress router path
  engine.py      flow enumeration, comparison, findings, summaries
  reporting.py   text and JSON renderers
  suite.py       scenario suite with expected counts
  cli.py         command-line interface
```

The tests are split by concern: `test_loader.py` (validation),
`test_evaluator.py` (ACL and router semantics), `test_engine.py` (comparison),
`test_scenarios.py` (the six documented outcomes), and `test_cli.py` (exit codes
and output contracts).

## Roadmap

- Model return traffic and report which reference rules would need to change.
- Import a real `show running-config` export and translate it into the JSON model.
- Detect shadowed and redundant rules without an intended policy.
- Reason about address ranges symbolically instead of enumerating hosts.
- Compare two configurations and show which flows changed.

## License

MIT. See [LICENSE](LICENSE).
