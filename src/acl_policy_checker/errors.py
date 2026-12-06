"""Errors raised for invalid or unreadable input files."""

from __future__ import annotations


class ConfigError(ValueError):
    """A topology, policy, ACL configuration, or suite file is invalid."""
