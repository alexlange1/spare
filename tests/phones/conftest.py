"""Make the repository root importable so phone tests can share ``tests.fixtures.phones`` fakes.

``tests/phones`` has no ``__init__.py``, so under plain ``pytest`` (not ``python -m pytest``) the repository
root is not on ``sys.path``. Setting ``pythonpath = ["."]`` in ``[tool.pytest.ini_options]`` would make this
file unnecessary.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parents[2])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
