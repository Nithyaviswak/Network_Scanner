"""Pytest configuration for the Network Scanner test suite."""

import sys
from pathlib import Path

# Make the project root importable (``from src.scanner import ...``).
sys.path.insert(0, str(Path(__file__).resolve().parent))
