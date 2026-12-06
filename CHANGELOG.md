# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-06

### Added

- Return-path checking. For a permitted TCP or ICMP conversation, the
  responder's packet is now evaluated through the same interface path. If the
  reply is dropped, the flow is reported as an `OUTAGE` with a reason beginning
  `reply blocked:` and naming the ACL line that dropped it.
- `established` on TCP rules, which matches only reply packets, mirroring the
  Cisco keyword. It cannot be combined with `dst_port`, because a reply is
  addressed to the client's ephemeral port, not the service port.
- `icmp_type` on ICMP rules (`echo` or `echo-reply`), which does the same job for
  ICMP, because ICMP has no `established` keyword.
- `configs/bug_return_blocked.json` and a matching suite scenario. It is the
  configuration that shipped as the reference in 1.0: every request is permitted
  and every reply is dropped, for 0 violations and 11 outages.

### Changed

- `configs/correct.json` and the other reference configurations now include the
  reply permits a stateless ACL needs, so the reference is actually correct.
- The `bug_wrong_direction` scenario now reports 18 violations and 2 outages:
  the guest ACL bound outbound on the ingress interface also drops the two guest
  HTTP replies.
- Suite size grows from six to seven configurations; the test suite from 86 to
  106 tests.

### Fixed

- The version 1.0 reference configuration was not correct. It passed its own
  suite because the checker only looked at initiating packets, and a config that
  breaks every session was scored 0/0. That blind spot is now executable as a
  regression scenario.

## [1.0.1] - 2026-12-06

### Fixed

- A configuration that binds the ACL in the wrong direction is now reported as
  such. Previously "no ACL bound" and "ACL bound the wrong way round" both
  produced `no ACL applied on the path`, so the report hid the real
  misconfiguration and the two failure modes looked identical.
- Findings now name the interface and direction of a misplaced binding, which
  points at the correct fix: flip the direction instead of adding an ACL.

## [1.0.0] - 2026-12-06

### Added

- Installable `acl-policy-checker` package with a `check`, `validate`, and
  `suite` command.
- Strict validation of topologies, policies, ACL configurations, and suites,
  with file and JSON-path context in every error.
- JSON output for automation and text output for humans.
- `suite.json`, which records the expected violation and outage counts for the
  six reference configurations and is enforced in CI.
- MIT license, documentation for the configuration schema and evaluation model,
  and a GitHub Actions matrix on Python 3.10, 3.11, and 3.12.
- 84 tests and 94% branch coverage.

### Changed

- Refactored the single-file script into a package with separate model, loader,
  evaluator, engine, reporting, suite, and CLI modules.
- ACL networks are compiled once at load time instead of re-parsed for every
  flow.
- Output order is deterministic across hosts, flows, and services.
- The scenario configuration files are formatted consistently.

### Fixed

- A binding that references an undefined ACL is now a validation error instead
  of being silently treated as permit.
- Invalid CIDRs, actions, protocols, ports, directions, interfaces, and duplicate
  bindings are rejected before evaluation.
- The command exits `1` when a configuration has mismatches and `2` on invalid
  input, so it can be used as a CI gate.

### Compatibility

- The JSON file schema remains compatible with the previous version.
- `python acl_checker.py CONFIG` still works from a clone; the installed command
  is `acl-policy-checker`.
