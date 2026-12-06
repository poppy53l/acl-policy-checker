"""Compatibility entry point for `python acl_checker.py`.

The installed command is `acl-policy-checker`; `python -m acl_policy_checker`
works after `pip install -e .`. This file keeps the original invocation working
from a clone without packaging.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from acl_policy_checker.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
