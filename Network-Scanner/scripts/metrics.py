"""Report source-size metrics for the Network Scanner project.

Usage:
    python scripts/metrics.py
"""

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    ROOT / "main.py",
    ROOT / "setup.py",
    ROOT / "conftest.py",
    *sorted((ROOT / "src").glob("*.py")),
    *sorted((ROOT / "_imports_").glob("*.py")),
    *sorted((ROOT / "tests").glob("*.py")),
    *sorted((ROOT / "scripts").glob("*.py")),
]


def main() -> int:
    total_loc = total_sloc = total_funcs = total_classes = 0
    rows = []

    for path in TARGETS:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        loc = len(lines)
        sloc = sum(
            1
            for line in lines
            if line.strip() and not line.strip().startswith("#")
        )
        tree = ast.parse(text)
        funcs = sum(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for node in ast.walk(tree)
        )
        classes = sum(isinstance(node, ast.ClassDef) for node in ast.walk(tree))

        total_loc += loc
        total_sloc += sloc
        total_funcs += funcs
        total_classes += classes
        rows.append(
            (path.relative_to(ROOT).as_posix(), loc, sloc, funcs, classes)
        )

    print(f"{'file':28} {'LOC':>5} {'SLOC':>5} {'funcs':>5} {'classes':>7}")
    print("-" * 56)
    for name, loc, sloc, funcs, classes in rows:
        print(f"{name:28} {loc:>5} {sloc:>5} {funcs:>5} {classes:>7}")
    print("-" * 56)
    print(
        f"{'TOTAL':28} {total_loc:>5} {total_sloc:>5} "
        f"{total_funcs:>5} {total_classes:>7}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
