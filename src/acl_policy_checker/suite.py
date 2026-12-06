"""Load and run a suite of scenarios with expected mismatch counts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .engine import Finding, Summary, compare, summarise
from .errors import ConfigError
from .loader import load_config, load_json, load_policy, load_topology

SUITE_KEYS = frozenset({"description", "topology", "policy", "scenarios"})
SCENARIO_KEYS = frozenset({"config", "violations", "outages"})


@dataclass(frozen=True)
class Scenario:
    """One configuration plus the counts the tool is expected to produce."""

    config: Path
    violations: int
    outages: int


@dataclass(frozen=True)
class Suite:
    """A scenario suite, with paths resolved relative to the suite file."""

    path: Path
    description: str
    topology: Path
    policy: Path
    scenarios: tuple[Scenario, ...]


@dataclass(frozen=True)
class ScenarioResult:
    """The actual result for one scenario."""

    scenario: Scenario
    description: str
    summary: Summary
    findings: list[Finding]

    @property
    def passed(self) -> bool:
        return (
            self.summary.violations == self.scenario.violations
            and self.summary.outages == self.scenario.outages
        )


@dataclass(frozen=True)
class SuiteResult:
    """Every scenario result plus aggregate pass/fail state."""

    suite: Suite
    results: tuple[ScenarioResult, ...]

    @property
    def passed(self) -> int:
        return sum(1 for result in self.results if result.passed)

    @property
    def failed(self) -> int:
        return len(self.results) - self.passed


def load_suite(path: Path | str) -> Suite:
    """Load and validate a suite file."""
    path = Path(path)
    data = load_json(path)
    unknown = sorted(set(data) - SUITE_KEYS)
    if unknown:
        raise ConfigError(
            f"{path}: unknown key(s) {', '.join(repr(key) for key in unknown)}; "
            f"allowed keys are {', '.join(sorted(SUITE_KEYS))}"
        )

    base = path.parent
    topology = _path_value(data, "topology", base, path)
    policy = _path_value(data, "policy", base, path)
    description = data.get("description", "")
    if not isinstance(description, str):
        raise ConfigError(f"{path}: description must be a string")

    raw_scenarios = data.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ConfigError(f"{path}: scenarios must be a non-empty JSON array")

    scenarios: list[Scenario] = []
    for index, raw in enumerate(raw_scenarios):
        where = f"{path}: scenarios[{index}]"
        if not isinstance(raw, dict):
            raise ConfigError(f"{where}: expected a JSON object")
        extra = sorted(set(raw) - SCENARIO_KEYS)
        if extra:
            raise ConfigError(f"{where}: unknown key(s) {', '.join(repr(key) for key in extra)}")
        config = _path_value(raw, "config", base, Path(where))
        violations = _count(raw, "violations", where)
        outages = _count(raw, "outages", where)
        scenarios.append(Scenario(config=config, violations=violations, outages=outages))

    return Suite(
        path=path,
        description=description,
        topology=topology,
        policy=policy,
        scenarios=tuple(scenarios),
    )


def run_suite(path: Path | str) -> SuiteResult:
    """Load a suite, run every scenario, and compare counts with expectations."""
    suite = load_suite(path)
    topology = load_topology(suite.topology)
    policy = load_policy(suite.policy, topology)

    results: list[ScenarioResult] = []
    for scenario in suite.scenarios:
        config = load_config(scenario.config, topology)
        findings = compare(topology, policy, config)
        results.append(
            ScenarioResult(
                scenario=scenario,
                description=config.description,
                summary=summarise(findings),
                findings=findings,
            )
        )
    return SuiteResult(suite=suite, results=tuple(results))


def render_suite_text(result: SuiteResult) -> str:
    """Render a suite result as plain text."""
    lines = [f"=== Scenario suite: {result.suite.path} ==="]
    if result.suite.description:
        lines.append(result.suite.description)
    lines.append("")

    width = max(len(scenario.config.stem) for scenario in result.suite.scenarios)
    for scenario_result in result.results:
        scenario = scenario_result.scenario
        summary = scenario_result.summary
        status = "PASS" if scenario_result.passed else "FAIL"
        expected = f"{scenario.violations}/{scenario.outages}"
        actual = f"{summary.violations}/{summary.outages}"
        lines.append(
            f"  {status}  {scenario.config.stem:<{width}}  expected {expected}, got {actual}"
        )
        if not scenario_result.passed:
            for finding in scenario_result.findings:
                if finding.outcome.value == "OK":
                    continue
                lines.append(
                    f"        {finding.outcome.value}: {finding.flow.label} ({finding.reason})"
                )
    lines.append("")
    lines.append(f"{result.passed} passed, {result.failed} failed")
    return "\n".join(lines)


def render_suite_json(result: SuiteResult) -> dict[str, Any]:
    """Build a JSON-serialisable suite result."""
    return {
        "suite": str(result.suite.path),
        "result": "pass" if result.failed == 0 else "fail",
        "passed": result.passed,
        "failed": result.failed,
        "scenarios": [
            {
                "config": str(scenario_result.scenario.config),
                "name": scenario_result.scenario.config.stem,
                "description": scenario_result.description,
                "expected": {
                    "violations": scenario_result.scenario.violations,
                    "outages": scenario_result.scenario.outages,
                },
                "summary": scenario_result.summary.to_dict(),
                "passed": scenario_result.passed,
            }
            for scenario_result in result.results
        ],
    }


def _path_value(data: dict[str, Any], key: str, base: Path, where: Path) -> Path:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where}: {key} must be a non-empty string path")
    return (base / value).resolve()


def _count(data: dict[str, Any], key: str, where: str) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigError(f"{where}: {key} must be a non-negative integer")
    return value
