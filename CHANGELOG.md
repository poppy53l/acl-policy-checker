# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
