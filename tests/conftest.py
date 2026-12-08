"""Pytest bootstrap ensuring project root is on sys.path and codealpha_sniffer initializes first."""

from pathlib import Path
import sys

ROOT = str(Path(__file__).resolve().parent.parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import codealpha_sniffer  # noqa: F401, E402
