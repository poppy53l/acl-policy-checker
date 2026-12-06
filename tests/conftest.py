from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from acl_policy_checker.loader import load_config, load_policy, load_topology  # noqa: E402


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def topology():
    return load_topology(ROOT / "network" / "topology.json")


@pytest.fixture(scope="session")
def policy(topology):
    return load_policy(ROOT / "network" / "policy.json", topology)


@pytest.fixture
def scenario(topology):
    def load(name: str):
        return load_config(ROOT / "configs" / f"{name}.json", topology)

    return load
